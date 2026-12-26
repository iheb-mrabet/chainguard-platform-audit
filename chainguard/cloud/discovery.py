"""Opt-in outbound PR discovery for local or hosted operators without public webhook access."""
import os
import signal
import time

from .config import private_file
from .heartbeat import Pulse
from .installation import InstallationClient
from .provider import ProviderUnavailable
from .queue import DiscoveryStore,QueueUnavailable


def cycle(store,github,after=0):
    repositories=store.repositories(after)
    for repo in repositories:
        try:
            if repo.get('default_monitor_enabled'):
                store.schedule_default(repo,github.default_head(repo))
            if repo.get('pr_checks_enabled',True):
                for pr in github.open_pull_requests(repo):
                    if not pr['draft']:store.schedule(repo,pr)
        except (ProviderUnavailable,QueueUnavailable):
            # No token, repository name, or provider response is logged.
            print('PR discovery unavailable or workspace queue capacity reached; will retry next cycle.',flush=True)
    return repositories[-1]['github_repository_id'] if len(repositories)==20 else 0


def run():
    store=DiscoveryStore(private_file('CG_CLOUD_DISCOVERY_DSN_FILE'))
    github=InstallationClient(os.environ['CG_GITHUB_APP_ID'],os.environ['CG_GITHUB_PRIVATE_KEY_FILE'])
    after=0
    print('Automatic default branch and PR discovery (including public forks) for opted-in repositories.',flush=True)
    with Pulse(store):
        while True:
            try:after=cycle(store,github,after)
            except store.driver.OperationalError:
                print('PR discovery database unavailable; will retry next cycle.',flush=True)
            time.sleep(90)


if __name__=='__main__':
    def stop(_signal,_frame):raise KeyboardInterrupt
    signal.signal(signal.SIGTERM,stop)
    try:run()
    except KeyboardInterrupt:pass

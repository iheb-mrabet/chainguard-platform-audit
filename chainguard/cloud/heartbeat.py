"""Periodic process liveness; queue leases, not heartbeat, establish job progress."""
from threading import Event,Thread


class Pulse:
    def __init__(self,store,interval=30):
        self.store,self.interval=store,interval
        self.stop=Event()
        self.thread=Thread(target=self.loop,daemon=True,name='service-heartbeat')

    def beat(self):
        try:self.store.heartbeat()
        except self.store.driver.Error:
            print('Service heartbeat unavailable; monitoring may be stale.',flush=True)

    def loop(self):
        while not self.stop.wait(self.interval):
            self.beat()

    def __enter__(self):
        self.beat()
        self.thread.start()
        return self

    def __exit__(self,*_):
        self.stop.set()
        self.thread.join(timeout=3)

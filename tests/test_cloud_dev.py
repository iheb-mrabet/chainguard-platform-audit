"""Developer launcher secrets, role environment and image pinning contracts."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from importlib.util import find_spec
from unittest.mock import patch

from scripts.cloud_dev import (private_value,image_digest,role_env,provider_credentials,
    load_scanner_configuration,configure_ai,launch_lock,scanner_preflight,StartupCheckError)


class CloudDevTests(unittest.TestCase):
    def test_private_secret_is_created_once_and_unsafe_file_rejected(self):
        with TemporaryDirectory() as d:
            root=Path(d)
            first=private_value(root,'credential',lambda:'example-first')
            second=private_value(root,'credential',lambda:'incorrect')
            self.assertEqual(first,second)
            path=root/'credential';self.assertEqual(path.stat().st_mode & 0o777,0o600)
            path.chmod(0o644)
            with self.assertRaises(RuntimeError):private_value(root,'credential',lambda:'incorrect')

    def test_image_is_resolved_and_persisted_by_digest(self):
        with TemporaryDirectory() as d:
            root=Path(d);digest='postgres@sha256:'+'a'*64
            with patch('scripts.cloud_dev.docker',side_effect=['',f'["{digest}"]']) as docker:
                self.assertEqual(image_digest(root),digest)
                self.assertEqual(image_digest(root),digest)
                self.assertEqual(docker.call_count,2)

    def test_role_environment_has_only_explicit_credential_paths(self):
        env=role_env({'PATH':'/usr/bin'},{'API_FILE':'/api','WORKER_FILE':'/worker'},('API_FILE',))
        self.assertEqual(env,{'PATH':'/usr/bin','API_FILE':'/api'})

    def test_temporary_groq_credential_scoped_to_remediation_only(self):
        with patch.dict('os.environ',{'CG_AI_API_KEY_FILE':'/nonexistent/stale-openai-key'},clear=True):
            enabled,secret=provider_credentials('groq','openai/gpt-oss-120b','fixture-credential',True)
            self.assertTrue(enabled)
            self.assertEqual(secret,{'GROQ_API_KEY':'fixture-credential'})
            values={'CG_AI_PROVIDER':'groq',**secret}
            self.assertNotIn('GROQ_API_KEY',role_env({},values,('CG_AI_PROVIDER',)))
            self.assertEqual(role_env({},values,('GROQ_API_KEY',)),secret)
            self.assertEqual(provider_credentials('groq','openai/gpt-oss-120b','fixture-credential',False),(False,{}))
        with patch.dict('os.environ',{},clear=True):
            self.assertEqual(provider_credentials('groq','openai/gpt-oss-120b',None,True),(False,{}))
            self.assertEqual(provider_credentials('ollama','qwen:7b','fixture-credential',True),(True,{}))
            self.assertEqual(provider_credentials('openai','configured-model','fixture-credential',True),(False,{}))

    def test_scanner_config_is_literal_and_explicit_env_wins(self):
        import os
        with TemporaryDirectory() as d:
            root=Path(d);cfg=root/'scanners.env'
            digest='example/scanner@sha256:'+'a'*64
            cfg.write_text(f'export CG_SEMGREP_IMAGE="{digest}"\nCG_TRIVY_CACHE="$HOME/.cache/scans"\n')
            cfg.chmod(0o600)
            with patch.dict('os.environ',{'CG_SEMGREP_IMAGE':'explicit'},clear=True):
                load_scanner_configuration(cfg)
                self.assertEqual(os.environ['CG_SEMGREP_IMAGE'],'explicit')
                self.assertEqual(os.environ['CG_TRIVY_CACHE'],str(Path.home()/'.cache/scans'))
            cfg.write_text('export CG_TRIVY_CACHE=$(echo unsafe)\n')
            with self.assertRaises(StartupCheckError):load_scanner_configuration(cfg)
            cfg.chmod(0o644)
            with self.assertRaises(StartupCheckError):load_scanner_configuration(cfg)

    def test_launcher_defaults_and_exclusive_lock(self):
        import os
        with patch.dict('os.environ',{},clear=True):
            configure_ai('temporary',True)
            self.assertEqual(os.environ['CG_AI_PROVIDER'],'groq')
            self.assertEqual(os.environ['CG_AI_MODEL'],'openai/gpt-oss-120b')
            self.assertEqual(os.environ['CG_CLOUD_AI_PUBLISH'],'1')
            self.assertNotIn('GROQ_API_KEY',os.environ)
        with patch.dict('os.environ',{'CG_AI_PROVIDER':'ollama','CG_AI_MODEL':'local-model'},clear=True):
            configure_ai('temporary')
            self.assertEqual(os.environ['CG_AI_PROVIDER'],'ollama')
            self.assertEqual(os.environ['CG_AI_MODEL'],'local-model')
            self.assertNotIn('CG_CLOUD_AI_PUBLISH',os.environ)
        with TemporaryDirectory() as d:
            root=Path(d)
            with launch_lock(root):
                with self.assertRaises(StartupCheckError):launch_lock(root)
            with launch_lock(root):pass

    def test_scanner_preflight_fails_before_workers_start(self):
        with TemporaryDirectory() as d:
            root=Path(d);(root/'db').mkdir();(root/'db'/'trivy.db').touch()
            env={f'CG_{name}_IMAGE':'example/scanner@sha256:'+'a'*64 for name in ('SEMGREP','GITLEAKS','TRIVY')}
            env['CG_TRIVY_CACHE']=str(root)
            with patch.dict('os.environ',env,clear=True),patch('scripts.cloud_dev.docker') as docker:
                scanner_preflight();self.assertEqual(docker.call_count,3)
                (root/'db'/'trivy.db').unlink()
                with self.assertRaises(StartupCheckError):scanner_preflight()

    def test_backup_is_private_no_overwrite_and_cleans_failed_dump(self):
        from scripts.cloud_dev import database_backup
        from subprocess import CalledProcessError
        with TemporaryDirectory() as d:
            root=Path(d);(root/'postgres-image').touch()
            dest=root/'backup.dump'
            def dump(*args,stdout,**kwargs):stdout.write(b'PGDMP fixture')
            with patch('scripts.cloud_dev.database_port',return_value=55432),patch('scripts.cloud_dev.image_digest',return_value='postgres@sha256:'+'a'*64),patch('scripts.cloud_dev.docker',return_value='a'*64),patch('scripts.cloud_dev.subprocess.run',side_effect=dump):
                database_backup(root,dest)
                self.assertEqual(dest.stat().st_mode & 0o777,0o600)
                with self.assertRaises(StartupCheckError):database_backup(root,dest)
            failed=root/'failed.dump'
            with patch('scripts.cloud_dev.database_port',return_value=55432),patch('scripts.cloud_dev.image_digest',return_value='postgres@sha256:'+'a'*64),patch('scripts.cloud_dev.docker',return_value='a'*64),patch('scripts.cloud_dev.subprocess.run',side_effect=CalledProcessError(1,'pg_dump')):
                with self.assertRaises(CalledProcessError):database_backup(root,failed)
                self.assertFalse(failed.exists())

    @unittest.skipUnless(find_spec("psycopg"), "requires cloud dependencies")
    def test_saved_port_survives_upgrade(self):
        from scripts.cloud_dev import database_port
        with TemporaryDirectory() as d:
            root=Path(d)
            self.assertEqual(database_port(root,None),5433)
            self.assertEqual(database_port(root,55432),55432)
            private_value(root,'cg_runtime-dsn',lambda:'host=127.0.0.1 port=55432 dbname=cg_cloud')
            self.assertEqual(database_port(root,None),55432)
            with self.assertRaises(RuntimeError):database_port(root,5433)

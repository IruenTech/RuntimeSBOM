import importlib.util
from pathlib import Path
import unittest
ROOT=Path(__file__).resolve().parents[1]
SOURCES=ROOT

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,ROOT/path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module

class PatcherTests(unittest.TestCase):
    def test_agent_event_mode_only(self):
        p=load('agentpatch','scripts/phase35-apply-agent.py')
        s=(SOURCES/'src/main/java/com/iruen/runtimesbom/RuntimeSbomAgent.java').read_text()
        changed=p.apply(s)
        self.assertIn('pipeline="events"',changed)
        self.assertIn('if("legacy".equals(pipeline) && interval>0)',changed)
        self.assertIn('RuntimeEventReporter',changed)
        self.assertEqual(p.apply(changed),changed)
    def test_collector_endpoint(self):
        p=load('collectorpatch','scripts/phase35-apply-collector.py')
        s=(SOURCES/'collector/server.py').read_text()
        changed=p.apply(s)
        self.assertIn("route == '/api/v1/runtime/events'",changed)
        self.assertIn('phase35_events.initialize',changed)
        self.assertEqual(p.apply(changed),changed)
    def test_maven_version_separation(self):
        p=load('versionpatch','scripts/phase35-apply-version.py')
        s=(SOURCES/'pom.xml').read_text()
        self.assertEqual(p.apply(s),s)
        self.assertIn('1.0.0-phase35-SNAPSHOT',s)

    def test_transport_content_type(self):
        p=load('transportpatch','scripts/phase35-apply-transport.py')
        s=(SOURCES/'src/main/java/com/iruen/runtimesbom/CollectorClient.java').read_text()
        changed=p.apply(s)
        self.assertIn('application/json',changed)
        self.assertEqual(p.apply(changed),changed)

if __name__=='__main__':unittest.main()

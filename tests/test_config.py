import unittest
from pathlib import Path
import xml.etree.ElementTree as ET
import re

ROOT=Path(__file__).resolve().parents[1]
class ConfigurationTests(unittest.TestCase):
    def test_rule_ids_and_references(self):
        rules=ET.parse(ROOT/'rules/soc_lab_rules.xml').getroot().findall('rule')
        ids=[int(r.attrib['id']) for r in rules]
        self.assertEqual(len(ids),len(set(ids)))
        self.assertTrue(all(100000<=i<=120000 for i in ids))
        for r in rules:
            for field in r.findall('field'):re.compile(field.text)
            ref=r.findtext('if_matched_sid')
            if ref:self.assertIn(int(ref),ids)
    def test_powershell_pattern(self):
        root=ET.parse(ROOT/'rules/soc_lab_rules.xml').getroot()
        pattern=root.find("rule[@id='110102']/field[@name='win.eventdata.image']").text
        self.assertTrue(re.search(pattern,r'C:\Windows\System32\PowerShell.EXE'))
        self.assertFalse(re.search(pattern,r'C:\Windows\notepad.exe'))
    def test_agent_snippet(self):
        root=ET.parse(ROOT/'config/windows-agent-snippets.xml').getroot()
        self.assertEqual(root.findtext('localfile/log_format'),'eventchannel')
        self.assertEqual(root.find('syscheck/directories').attrib['realtime'],'yes')

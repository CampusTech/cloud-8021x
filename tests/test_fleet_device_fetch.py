"""Run the deployed fleet-device-fetch.sh Python body against fake Fleet responses."""
import io
import json
from pathlib import Path
import tempfile
import unittest
import urllib.error
import urllib.parse
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def fetch_body():
    text = (ROOT / 'scripts/startup.sh').read_text()
    block = text.split("cat > /usr/local/bin/fleet-device-fetch.sh << 'FLEETFETCHEOF'", 1)[1]
    return block.split("python3 << 'PYEOF'\n", 1)[1].split('\nPYEOF', 1)[0]


class FleetDeviceFetchTests(unittest.TestCase):
    def run_fetch(self, routes, serial='ABC123'):
        seen = []

        def urlopen(req, timeout=None):
            url = urllib.parse.urlsplit(req.full_url)
            path = url.path + ('?' + url.query if url.query else '')
            seen.append(path)
            if path not in routes:
                raise urllib.error.HTTPError(req.full_url, 410, 'Gone', {}, None)
            return io.BytesIO(json.dumps(routes[path]).encode())

        with tempfile.TemporaryDirectory() as d:
            cred, cache = Path(d, 'cred.json'), Path(d, 'cache.json')
            cred.write_text(json.dumps({'url': 'https://fleet.example', 'token': 't'}))
            code = fetch_body().replace('/run/fleet-credentials.json', str(cred)) \
                               .replace('/etc/freeradius/3.0/fleet-device-cache.json', str(cache))
            with patch('urllib.request.urlopen', urlopen), patch.dict('os.environ', {'SERIAL': serial}):
                try:
                    exec(compile(code, 'fleet-device-fetch', 'exec'), {'__name__': '__main__'})
                except SystemExit:
                    pass
            return seen, (json.loads(cache.read_text()) if cache.exists() else {})

    def test_resolves_serial_without_removed_identifier_endpoint(self):
        # Fleet 5 returns 410 for /hosts/identifier/:identifier. The list search
        # plus detail-by-id path works on both Fleet 4.96 and Fleet 5.
        seen, cache = self.run_fetch({
            '/api/v1/fleet/hosts?query=ABC123&per_page=100&page=0': {'hosts': [
                {'id': 9, 'hardware_serial': 'XABC1234'},
                {'id': 7, 'hardware_serial': 'abc123'},
            ]},
            '/api/v1/fleet/hosts/7': {'host': {
                'display_name': 'Mac', 'hardware_model': 'Mac16,1',
                'end_users': [{'idp_username': 'a@campus.edu'}]}},
        })
        self.assertFalse(any('/identifier/' in p for p in seen), seen)
        self.assertEqual(cache['ABC123']['email'], 'a@campus.edu')
        self.assertEqual(cache['ABC123']['device_name'], 'Mac')

    def test_unknown_serial_leaves_cache_untouched(self):
        _, cache = self.run_fetch({'/api/v1/fleet/hosts?query=ABC123&per_page=100&page=0': {'hosts': []}})
        self.assertEqual(cache, {})


    def test_pages_until_exact_serial_match(self):
        # Search also matches hostnames etc.; the exact serial can be on a later page.
        decoys = [{'id': 100 + i, 'hardware_serial': f'ZABC123{i:03d}'} for i in range(100)]
        seen, cache = self.run_fetch({
            '/api/v1/fleet/hosts?query=ABC123&per_page=100&page=0': {'hosts': decoys},
            '/api/v1/fleet/hosts?query=ABC123&per_page=100&page=1': {'hosts': [
                {'id': 7, 'hardware_serial': 'ABC123'}]},
            '/api/v1/fleet/hosts/7': {'host': {'display_name': 'Mac', 'end_users': []}},
        })
        self.assertIn('/api/v1/fleet/hosts/7', seen)
        self.assertEqual(cache['ABC123']['device_name'], 'Mac')


    def test_rejects_malformed_serial_without_calling_fleet(self):
        # SERIAL derives from the client-supplied EAP identity.
        for bad in ('A', 'a b', 'x' * 64, '../hosts', 'ABC%20'):
            with self.subTest(serial=bad):
                seen, cache = self.run_fetch({}, serial=bad)
                self.assertEqual(seen, [])
                self.assertEqual(cache, {})

    def test_stops_after_page_cap(self):
        full = {'hosts': [{'id': i, 'hardware_serial': 'NOPE'} for i in range(100)]}
        routes = {f'/api/v1/fleet/hosts?query=ABC123&per_page=100&page={p}': full for p in range(50)}
        seen, cache = self.run_fetch(routes)
        self.assertLessEqual(len(seen), 10)
        self.assertEqual(cache, {})


if __name__ == '__main__':
    unittest.main()

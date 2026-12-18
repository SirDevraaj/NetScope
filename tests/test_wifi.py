import unittest

from netscope.wifi import (
    _capacity_mbps,
    parse_bandwidth,
    parse_interfaces,
    parse_link,
    parse_noise,
    parse_station,
)


class WifiParserTests(unittest.TestCase):
    def test_parse_interfaces(self):
        output = "phy#0\n Interface wlan0\n  type managed\n Interface wlp2s0\n"
        self.assertEqual(parse_interfaces(output), ["wlan0", "wlp2s0"])

    def test_parse_link(self):
        output = """Connected to aa:bb:cc:dd:ee:ff
SSID: LabWiFi
freq: 5180
signal: -48 dBm
rx bitrate: 585.0 MBit/s VHT-MCS 7 80MHz short GI
tx bitrate: 520.0 MBit/s VHT-MCS 6 80MHz
"""
        parsed = parse_link(output)
        self.assertTrue(parsed["connected"])
        self.assertEqual(parsed["ssid"], "LabWiFi")
        self.assertEqual(parsed["signal_dbm"], -48)
        self.assertEqual(parsed["frequency_mhz"], 5180)

    def test_parse_unconnected_link(self):
        self.assertEqual(parse_link("Not connected.\n"), {"connected": False})

    def test_parse_bandwidth_from_interface_info(self):
        self.assertEqual(parse_bandwidth("channel 36 (5180 MHz), width: 80 MHz, center1: 5210 MHz"), 80)

    def test_parse_bandwidth_from_rate(self):
        self.assertEqual(parse_bandwidth("585.0 MBit/s VHT-MCS 7 80MHz short GI"), 80)

    def test_parse_noise_uses_active_frequency(self):
        output = """frequency: 2412 MHz
 noise: -96 dBm
 frequency: 5180 MHz [in use]
 noise: -93 dBm
"""
        self.assertEqual(parse_noise(output), -93)

    def test_parse_station_counters(self):
        output = """signal avg: -51 [-51] dBm
rx bytes: 12345
tx bytes: 6789
rx packets: 120
tx packets: 80
"""
        parsed = parse_station(output)
        self.assertEqual(parsed["signal_avg_dbm"], -51)
        self.assertEqual(parsed["rx_bytes"], 12345)
        self.assertEqual(parsed["tx_packets"], 80)

    def test_capacity_estimate(self):
        self.assertGreater(_capacity_mbps(80, 30), 0)
        self.assertIsNone(_capacity_mbps(None, 30))


if __name__ == "__main__":
    unittest.main()

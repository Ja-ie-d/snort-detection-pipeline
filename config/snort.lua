-- Minimal Snort 3 configuration for testing our own rules.
HOME_NET = '10.0.0.0/24'
EXTERNAL_NET = 'any'

-- Rebuild TCP conversations so rules can reason about connections.
stream = { }
stream_ip = { }
stream_icmp = { }
stream_tcp = { }
stream_udp = { }

ips =
{
    include = '../rules/local.rules',
    variables = { nets = { HOME_NET = HOME_NET, EXTERNAL_NET = EXTERNAL_NET } },
}

-- One JSON object per alert: easy for Python now, and for a SIEM later.
alert_json =
{
    fields = 'timestamp gid sid rev msg proto src_addr src_port dst_addr dst_port',
}

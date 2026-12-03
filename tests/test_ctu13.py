"""scripts/ctu13.py: binetflow label bucketing, CEST timestamps, and flow-to-label matching."""
import importlib.util
from datetime import datetime, timedelta, timezone
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "ctu13", Path(__file__).resolve().parents[1] / "scripts" / "ctu13.py"
)
ctu = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ctu)


def test_bucket_label_maps_and_excludes_consistently():
    assert ctu.bucket_label("flow=From-Botnet-V42-UDP-DNS") == "Botnet"
    assert ctu.bucket_label("flow=From-Normal-V46-Stribrek") == "Normal"
    assert ctu.bucket_label("flow=Normal-V52") == "Normal"
    assert ctu.bucket_label("flow=To-Botnet-V42") == "To-Botnet"
    assert ctu.bucket_label("flow=To-Normal-V46") == "To-Normal"
    assert ctu.bucket_label("flow=Background-UDP-Established") == "Background"


def test_parse_bf_ts_is_cest_utc_plus_2():
    ts = ctu.parse_bf_ts("2011/08/15 16:52:50.500000")
    expected = datetime(2011, 8, 15, 14, 52, 50, 500000, tzinfo=timezone.utc).timestamp()
    assert ts == expected


def test_match_flow_label_handles_tcp_icmp_background_and_slack(tmp_path):
    bf = tmp_path / "sample.binetflow"
    bf.write_text(
        "StartTime,Dur,Proto,SrcAddr,Sport,Dir,DstAddr,Dport,State,sTos,dTos,TotPkts,TotBytes,SrcBytes,Label\n"
        "2011/08/15 16:52:50.000000,10.0,tcp,147.32.84.165,1027,->,74.125.232.195,80,FSPA_FSPA,0,0,10,1000,400,flow=From-Botnet-V46-TCP\n"
        "2011/08/15 16:53:00.000000,2.0,udp,147.32.84.170,5000,->,147.32.80.9,53,CON,0,0,2,200,80,flow=From-Normal-V46-Stribrek\n"
        "2011/08/15 16:54:00.000000,30.0,icmp,147.32.84.191,0x0011,->,147.32.96.69,,MAS,0,0,50,2000,2000,flow=From-Botnet-V52-2-ICMP\n"
        "2011/08/15 16:55:00.000000,1.0,tcp,147.32.84.59,2000,->,1.2.3.4,443,FSPA,0,0,4,300,150,flow=Background-TCP-Established\n"
        "2011/08/15 16:56:00.000000,1.0,tcp,9.9.9.9,1234,->,147.32.84.170,80,FSPA,0,0,4,300,150,flow=To-Normal-V46\n",
        encoding="utf-8",
    )
    idx, counts = ctu.load_binetflow_index(bf)
    assert counts["Background"] == 1
    assert counts["Botnet"] == 2
    assert counts["Normal"] == 1
    assert counts["To-Normal"] == 1

    def zts(h, m, s):
        return datetime(2011, 8, 15, h - 2, m, s, tzinfo=timezone.utc).timestamp()

    assert ctu.match_flow_label(
        {"proto": "tcp", "src_ip": "147.32.84.165", "src_port": 1027, "dst_ip": "74.125.232.195", "dst_port": 80, "ts": zts(16, 52, 55)},
        idx,
    ) == "Botnet"
    assert ctu.match_flow_label(
        {"proto": "udp", "src_ip": "147.32.84.170", "src_port": 5000, "dst_ip": "147.32.80.9", "dst_port": 53, "ts": zts(16, 53, 1)},
        idx,
    ) == "Normal"
    # ICMP matches across different Zeek/Argus pseudo-ports
    assert ctu.match_flow_label(
        {"proto": "icmp", "src_ip": "147.32.84.191", "src_port": 8, "dst_ip": "147.32.96.69", "dst_port": 0, "ts": zts(16, 54, 15)},
        idx,
    ) == "Botnet"
    # Background matches its explicit binetflow bucket; absent key returns Unmatched
    assert ctu.match_flow_label(
        {"proto": "tcp", "src_ip": "147.32.84.59", "src_port": 2000, "dst_ip": "1.2.3.4", "dst_port": 443, "ts": zts(16, 55, 0)},
        idx,
    ) == "Background"
    assert ctu.match_flow_label(
        {"proto": "tcp", "src_ip": "10.0.0.1", "src_port": 1111, "dst_ip": "10.0.0.2", "dst_port": 2222, "ts": zts(16, 55, 0)},
        idx,
    ) == "Unmatched"
    # To-Normal preserves exclusion bucket
    assert ctu.match_flow_label(
        {"proto": "tcp", "src_ip": "9.9.9.9", "src_port": 1234, "dst_ip": "147.32.84.170", "dst_port": 80, "ts": zts(16, 56, 0)},
        idx,
    ) == "To-Normal"


def test_dns_http_partition_splits_flows_cleanly():
    rows = [
        {"features": {"service": "dns"}, "score": 0.99},
        {"features": {"service": "dns"}, "score": 0.10},
        {"features": {"service": "http"}, "score": 0.97},
        {"features": {"service": "-"}, "score": 0.20},
        {"features": {"service": "ssl"}, "score": 0.98},
    ]
    part = ctu.dns_http_partition(rows, threshold=0.9560)
    assert part["dns_or_http"]["flows"] == 3 and part["dns_or_http"]["hits"] == 2
    assert part["dns"]["flows"] == 2 and part["dns"]["hits"] == 1
    assert part["http"]["flows"] == 1 and part["http"]["hits"] == 1
    assert part["non_dns_http"]["flows"] == 2 and part["non_dns_http"]["hits"] == 1

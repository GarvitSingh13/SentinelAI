"""Unit test for the Kafka stream consumer's per-flow pipeline.

Redis, Postgres, WebSocket and Kafka are replaced with in-memory fakes so the
test checks only the wiring: classifier -> SHAP -> incident -> auto-block -> broadcast.
"""
import uuid
import pytest

from app.ml.classifier import IntrusionClassifier
from app.ml.explainer import FlowExplainer
from app.services import stream_consumer as sc


class FakeResult:
    def scalars(self):
        return self

    def first(self):
        return None


class FakeSession:
    def __init__(self, store):
        self.store = store

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    def add(self, obj):
        self.store.append(obj)

    async def flush(self):
        for obj in self.store:
            if getattr(obj, "id", None) is None:
                obj.id = uuid.uuid4()

    async def execute(self, stmt):
        return FakeResult()

    async def commit(self):
        await self.flush()


DOS_FLOW = {
    "src_ip": "185.220.101.7", "dst_ip": "10.0.0.12", "src_port": 50000, "dst_port": 80,
    "protocol": "TCP", "flow_duration_ms": 5.0, "total_fwd_packets": 400, "total_bwd_packets": 0,
    "flow_bytes_per_sec": 950000.0, "flow_packets_per_sec": 18000.0, "flow_iat_mean": 0.01,
    "flow_iat_std": 0.5, "fwd_packet_length_mean": 64.0, "bwd_packet_length_mean": 0.0,
    "packet_length_std": 4.0, "syn_flag_count": 400, "fin_flag_count": 0, "rst_flag_count": 0,
    "psh_flag_count": 0, "ack_flag_count": 0,
}


@pytest.mark.asyncio
async def test_consumer_detects_blocks_and_broadcasts(monkeypatch):
    saved, blocked, threats, mitigations = [], [], [], []

    async def fake_is_blacklisted(ip):
        return False

    async def fake_velocity(ip, window_seconds=10):
        return 1

    async def fake_blacklist(ip, duration_seconds=3600, reason="", attack_class="UNKNOWN"):
        blocked.append(ip)
        return {}

    async def fake_threat(payload):
        threats.append(payload)

    async def fake_mitigation(payload):
        mitigations.append(payload)

    async def fake_send_flow(payload, topic=None):
        return None

    monkeypatch.setattr(sc, "AsyncSessionLocal", lambda: FakeSession(saved))
    monkeypatch.setattr(sc.ThreatStateStore, "is_blacklisted", staticmethod(fake_is_blacklisted))
    monkeypatch.setattr(sc.ThreatStateStore, "record_ip_velocity", staticmethod(fake_velocity))
    monkeypatch.setattr(sc.ThreatStateStore, "blacklist_ip", staticmethod(fake_blacklist))
    monkeypatch.setattr(sc.ws_manager, "broadcast_threat", fake_threat)
    monkeypatch.setattr(sc.ws_manager, "broadcast_mitigation", fake_mitigation)
    monkeypatch.setattr(sc.stream_producer, "send_flow", fake_send_flow)

    consumer = sc.FlowStreamConsumer()
    await consumer._process_single_flow(
        DOS_FLOW, IntrusionClassifier.get_instance(), FlowExplainer.get_instance()
    )

    assert threats, "a DDoS flow must produce a threat broadcast"
    assert threats[0]["attack_class"] == "DOS_DDOS"
    assert threats[0]["shap_explanation"]["top_features"]
    assert blocked == ["185.220.101.7"]
    assert mitigations and mitigations[0]["action"] == "FIREWALL_BLOCK"
    assert any(type(o).__name__ == "NetworkFlow" for o in saved)

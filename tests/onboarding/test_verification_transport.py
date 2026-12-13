"""Deterministic byte transport and observation tests independent of host selector support."""
import contextlib
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from aet import sandbox as sb
from aet.verification import CanaryDetector
from contracts import res


class ReadyStreams:
    """One readiness event per registered fixture file per poll."""

    def __enter__(self):
        self.streams = {}
        return self

    def __exit__(self, *_):
        pass

    def register(self, stream, events):
        self.streams[stream] = SimpleNamespace(fileobj=stream)

    def unregister(self, stream):
        del self.streams[stream]

    def get_map(self):
        return self.streams

    def select(self, timeout):
        return [(key, 1) for key in self.streams.values()]


class ObservationTransportTests(unittest.TestCase):
    def drain(self, out=b"42\n", err=b"", limit=65536, **kwargs):
        with contextlib.ExitStack() as scope:
            def stream(data):
                f=scope.enter_context(tempfile.TemporaryFile())
                f.write(data)
                f.seek(0)
                return f
            proc=SimpleNamespace(stdout=stream(out),stderr=stream(err),stdin=stream(b""))
            scope.enter_context(patch.object(sb.selectors, "DefaultSelector", ReadyStreams))
            scope.enter_context(patch.object(sb.os, "set_blocking", create=True))
            return sb.drain(proc,kwargs.pop("deadline",time.monotonic()+5),limit,kwargs.pop("cancelled",lambda:False),**kwargs)

    def test_stderr_never_supplies_the_expected_response(self):
        detector=CanaryDetector()
        capture=bytearray()
        channel=sb.Duplex()
        channel.send(b"request")
        channel.close_input()
        diagnostics=[]
        result=self.drain(b"wrong", b"42\nAET_CREDENTIAL_CANARY_fixture", channel=channel,
                          capture=capture, diagnostic=diagnostics.append, stream_sink=detector.observe)
        self.assertEqual(result, ("exited", len(b"wrong42\nAET_CREDENTIAL_CANARY_fixture")))
        self.assertEqual(capture,b"wrong")
        self.assertTrue(detector.detected)
        self.assertEqual(channel.receive(),b"wrong")
        self.assertIsNone(channel.receive(0))
        self.assertIn(b"42\nAET_CREDENTIAL_CANARY_fixture",diagnostics)

    def test_caps_cancellation_and_deadline(self):
        self.assertEqual(self.drain(limit=2)[0],"output_limit")
        self.assertEqual(self.drain(deadline=0)[0],"timed_out")
        self.assertEqual(self.drain(cancelled=lambda:True)[0],"cancelled")
        channel=sb.Duplex()
        channel.send(b"excess input")
        self.assertEqual(self.drain(channel=channel,limit=1)[0],"input_limit")
        for _ in range(channel.outbound.maxsize):
            channel.outbound.put_nowait(b"pending")
        self.assertEqual(self.drain(channel=channel)[0],"transport_backpressure")
        channel=sb.Duplex()
        for bad in (None,b"",b"a"*65537):
            with self.assertRaises(res.ContractError):
                channel.send(bad)
        for _ in range(channel.inbound.maxsize):
            channel.send(b"request")
        with self.assertRaises(res.ContractError):
            channel.send(b"request")
        channel.close_input()
        with self.assertRaises(res.ContractError):
            channel.send(b"request")
        with self.assertRaises(res.ContractError):
            channel.receive(5)

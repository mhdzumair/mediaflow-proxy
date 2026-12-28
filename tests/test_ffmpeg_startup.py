import asyncio
from contextlib import AsyncExitStack, asynccontextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException

from mediaflow_proxy.remuxer import ffmpeg_stream as ff
from mediaflow_proxy.routes import proxy


@pytest.mark.parametrize("fallback,cpu_ready", [(True, True), (True, False), (False, True)])
async def test_vaapi_timeout(monkeypatch, tmp_path, fallback, cpu_ready):
    monkeypatch.setattr(ff, "DEVICE", str(tmp_path))
    monkeypatch.setattr(ff.settings, "transcode_prefer_gpu", True)
    monkeypatch.setattr(ff.settings, "ffmpeg_cpu_fallback", fallback)
    events = []

    @asynccontextmanager
    async def process(*args):
        encoder = args[args.index("-c:v") + 1]

        async def read(size):
            if encoder == "libx264" and cpu_ready:
                return b"mdat"
            raise asyncio.TimeoutError

        events.append(("open", encoder))
        try:
            yield SimpleNamespace(stdout=SimpleNamespace(read=read))
        finally:
            events.append(("close", encoder))

    monkeypatch.setattr(ff, "_process", process)
    async with AsyncExitStack() as stack:
        startup = ff._start(stack, "local", {"index": 0, "codec_name": "hevc"}, None, 0)
        if fallback and cpu_ready:
            _, prefix = await startup
            assert prefix == b"mdat"
            assert events[-1] == ("open", "libx264")
        else:
            with pytest.raises(HTTPException) as exc:
                await startup
            assert exc.value.status_code == 504
    expected = [("open", "h264_vaapi"), ("close", "h264_vaapi")]
    if fallback:
        expected.extend([("open", "libx264"), ("close", "libx264")])
    assert events == expected


async def test_partial_output_does_not_extend_startup_deadline(monkeypatch, tmp_path):
    monkeypatch.setattr(ff, "DEVICE", str(tmp_path))
    monkeypatch.setattr(ff.settings, "transcode_prefer_gpu", True)
    monkeypatch.setattr(ff.settings, "ffmpeg_cpu_fallback", True)
    now = 0
    budgets = []

    async def wait_for(read, timeout):
        nonlocal now
        budgets.append(timeout)
        delay, chunk = await read
        now += min(timeout, delay)
        if delay > timeout:
            raise asyncio.TimeoutError
        return chunk

    clock = SimpleNamespace(time=lambda: now)
    monkeypatch.setattr(
        ff,
        "asyncio",
        SimpleNamespace(get_running_loop=lambda: clock, wait_for=wait_for, TimeoutError=asyncio.TimeoutError),
    )

    @asynccontextmanager
    async def process(*args):
        # Both GPU reads would succeed under separate 25-second timeouts.
        chunks = [(15, b"ftyp"), (15, b"mdat")] if "h264_vaapi" in args else [(1, b"mdat")]
        yield SimpleNamespace(stdout=SimpleNamespace(read=AsyncMock(side_effect=chunks)))

    monkeypatch.setattr(ff, "_process", process)
    async with AsyncExitStack() as stack:
        _, prefix = await ff._start(stack, "local", {"index": 0, "codec_name": "hevc"}, None, 0)
        assert budgets == [25, 10, 25]
        assert prefix == b"mdat"


@pytest.mark.parametrize("method", ["HEAD", "GET"])
@pytest.mark.parametrize(
    "host,handler,probe",
    [("cdn.vidoza.net", None, False), ("media.example", "aggressive", False), ("media.example", None, True)],
)
async def test_automatic_probe_respects_rate_handler(monkeypatch, method, host, handler, probe):
    monkeypatch.setattr(proxy.settings, "enable_transcode", True)
    monkeypatch.setattr(proxy.settings, "transcode_backend", "ffmpeg")
    monkeypatch.setattr(proxy.settings, "ffmpeg_generated_streams", True)
    monkeypatch.setattr(proxy, "_check_not_internal_address", AsyncMock())
    monkeypatch.setattr(proxy, "proxy_stream", AsyncMock())
    monkeypatch.setattr(ff, "stream_mp4", AsyncMock(return_value=None))
    request = SimpleNamespace(method=method, query_params={"ffmpeg_auto": "1"})
    headers = SimpleNamespace(request={}, response={})
    url = f"https://{host}/video.mkv"
    await proxy.proxy_stream_endpoint(
        request, headers, destination=url, transformer=None, ratelimit=handler, transcode=False, start=None
    )
    assert ff.stream_mp4.await_count == int(probe)
    proxy.proxy_stream.assert_awaited_once_with(method, url, headers, None, handler)

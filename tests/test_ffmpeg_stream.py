import json
import shutil
import subprocess
from types import SimpleNamespace
from urllib.parse import urlparse, parse_qs

import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer
from fastapi import HTTPException

from mediaflow_proxy.main import generate_urls
from mediaflow_proxy.schemas import GenerateMultiUrlRequest
from mediaflow_proxy.remuxer import ffmpeg_stream as ff

pytestmark = pytest.mark.skipif(not shutil.which("ffmpeg") or not shutil.which("ffprobe"), reason="FFmpeg needed")


async def test_capacity(monkeypatch):
    monkeypatch.setattr(ff.settings, "ffmpeg_max_sessions", 1)
    async with ff._slot():
        with pytest.raises(HTTPException) as exc:
            async with ff._slot():
                pytest.fail("over capacity")
        assert exc.value.status_code == 503
    async with ff._slot():
        pass


@pytest.mark.parametrize("enabled", [True, False])
async def test_generation(enabled, monkeypatch):
    monkeypatch.setattr(ff.settings, "transcode_backend", "ffmpeg")
    monkeypatch.setattr(ff.settings, "ffmpeg_generated_streams", enabled)
    result = await generate_urls(
        GenerateMultiUrlRequest(
            mediaflow_proxy_url="https://example.org",
            urls=[
                dict(endpoint="/proxy/stream", destination_url="https://media.example.org/sample", filename=name)
                for name in ["movie.MKV", "subs.srt"]
            ],
        )
    )
    assert [parse_qs(urlparse(u).query).get("ffmpeg_auto") for u in result["urls"]] == [
        ["1"] if enabled else None,
        None,
    ]


@pytest.mark.parametrize("video,audio,start", [("mpeg4", "ac3", 0), ("libx264", "ac3", 1), ("libx264", "aac", 0)])
async def test_playback(tmp_path, monkeypatch, video, audio, start):
    monkeypatch.setattr(ff.settings, "ffmpeg_cpu_fallback", True)
    monkeypatch.setattr(ff, "DEVICE", "/missing-render-node")
    src = tmp_path / "input.mkv"
    subprocess.run(
        [
            "ffmpeg",
            "-v",
            "error",
            "-f",
            "lavfi",
            "-i",
            "testsrc2=size=320x240:rate=25",
            "-f",
            "lavfi",
            "-i",
            "sine=frequency=440",
            "-t",
            "3",
            "-c:v",
            video,
            "-g",
            "25",
            "-c:a",
            audio,
            str(src),
        ],
        check=True,
    )

    async def serve(request):
        assert request.headers.get("X-Test") == "yes"
        return web.FileResponse(src)

    app = web.Application()
    app.router.add_get("/film", serve)
    async with TestServer(app) as server:
        url = str(server.make_url("/film"))
        headers = {"X-Test": "yes", "range": "bytes=9999999-"}
        resp = await ff.stream_mp4(SimpleNamespace(method="GET"), url, headers, start, automatic=True)
        if audio == "aac":
            assert resp is None
            return
        try:
            data = b"".join([part async for part in resp.body_iterator])
        finally:
            await resp.resources.aclose()
        out = tmp_path / "converted.mp4"
        out.write_bytes(data)
        meta = json.loads(
            subprocess.check_output(
                ["ffprobe", "-v", "error", "-show_streams", "-show_format", "-of", "json", str(out)]
            )
        )
        assert [s["codec_name"] for s in meta["streams"]] == ["h264", "aac"]
        assert abs(float(meta["format"]["duration"]) - (3 - start)) < 0.4
        subprocess.run(["ffmpeg", "-v", "error", "-xerror", "-i", str(out), "-f", "null", "-"], check=True)


async def test_encrypted_batch(monkeypatch):
    from mediaflow_proxy.utils.crypto_utils import EncryptionHandler

    monkeypatch.setattr(ff.settings, "transcode_backend", "ffmpeg")
    monkeypatch.setattr(ff.settings, "ffmpeg_generated_streams", True)
    key = "integration-test-only"
    result = await generate_urls(
        GenerateMultiUrlRequest(
            mediaflow_proxy_url="https://example.org",
            api_password=key,
            urls=[
                dict(endpoint="/proxy/stream", destination_url="https://media.example.org/sample", filename="movie.mkv")
            ],
        )
    )
    url = result["urls"][0]
    assert "media.example.org" not in url
    token = url.split("/_token_")[1].split("/")[0]
    assert EncryptionHandler(key).decrypt_data(token, "127.0.0.1")["ffmpeg_auto"] == "1"


async def test_hdr(monkeypatch):
    async def probe(_):
        return {"color_transfer": "smpte2084"}, None, 5

    monkeypatch.setattr(ff, "_probe", probe)
    args = (SimpleNamespace(method="GET"), "https://example.org", {}, 0)
    assert await ff.stream_mp4(*args, automatic=True) is None
    with pytest.raises(HTTPException) as exc:
        await ff.stream_mp4(*args)
    assert exc.value.status_code == 415


def test_vaapi_args():
    args = ff._command(
        "http://127.0.0.1/", {"codec_name": "hevc", "index": 1}, {"codec_name": "eac3", "index": 2}, 0, True
    )
    assert "h264_vaapi" in args and "scale_vaapi=format=nv12" in args
    assert "aac" in args and "libx264" not in args


async def test_no_implicit_cpu(monkeypatch):
    monkeypatch.setattr(ff, "DEVICE", "/missing-render-node")
    monkeypatch.setattr(ff.settings, "ffmpeg_cpu_fallback", False)
    async with ff.AsyncExitStack() as stack:
        with pytest.raises(HTTPException) as exc:
            await ff._start(stack, "unused", {"codec_name": "hevc", "index": 0}, None, 0)
        assert exc.value.status_code == 503


async def test_disconnect_releases_slot_and_process(monkeypatch):
    from starlette.requests import ClientDisconnect

    monkeypatch.setattr(ff.settings, "ffmpeg_max_sessions", 1)
    async with ff.AsyncExitStack() as stack:
        await stack.enter_async_context(ff._slot())
        proc = await stack.enter_async_context(
            ff._process("ffmpeg", "-v", "error", "-f", "lavfi", "-i", "testsrc2", "-f", "rawvideo", "pipe:1")
        )

        async def chunks():
            while block := await proc.stdout.read(1024):
                yield block

        async def disconnected(message):
            if message["type"] == "http.response.body":
                raise OSError("disconnected")

        response = ff._Stream(chunks())
        response.resources = stack.pop_all()
        with pytest.raises(ClientDisconnect):
            await response({"type": "http", "asgi": {"spec_version": "2.4"}}, None, disconnected)
        assert proc.returncode is not None
        async with ff._slot():
            pass

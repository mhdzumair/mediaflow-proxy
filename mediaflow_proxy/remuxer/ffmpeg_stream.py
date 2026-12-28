"""Optional FFmpeg backend for progressive MP4 and Matroska sources."""

import asyncio
import json
import logging
import math
import os
import secrets
import tempfile
from contextlib import asynccontextmanager, AsyncExitStack
from pathlib import Path

import anyio
from aiohttp import web, ClientError, ClientTimeout
from fastapi import HTTPException
from starlette.responses import Response, StreamingResponse

from mediaflow_proxy.configs import settings
from mediaflow_proxy.utils.http_client import create_aiohttp_session

log = logging.getLogger(__name__)
DEVICE = "/dev/dri/renderD128"


@asynccontextmanager
async def _slot():
    import fcntl

    # Gunicorn workers share a temporary directory, not an asyncio semaphore.
    root = Path(tempfile.gettempdir()) / f"mfp-ffmpeg-{os.getuid()}"
    root.mkdir(mode=0o700, exist_ok=True)
    if root.is_symlink() or root.stat().st_uid != os.getuid() or root.stat().st_mode & 0o077:
        raise RuntimeError("Unsafe transcode lock directory")
    for n in range(settings.ffmpeg_max_sessions):
        with (root / str(n)).open("a") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                continue
            yield
            return
    raise HTTPException(503, "Transcode capacity reached", headers={"Retry-After": "5"})


@asynccontextmanager
async def _input(url, headers):
    # FFmpeg only sees an ephemeral loopback address. Keep source credentials,
    # URL handling and proxy selection inside MediaFlow.
    path = "/" + secrets.token_hex(24)
    # The route validates the initial destination. Do not follow unvalidated redirects.
    omit = {"range", "if-range", "accept-encoding", "host", "content-length", "transfer-encoding", "connection"}
    headers = {k: v for k, v in headers.items() if k.lower() not in omit}
    headers["accept-encoding"] = "identity"

    async def serve(request):
        h = dict(headers)
        if "Range" in request.headers:
            h["range"] = request.headers["Range"]
        try:
            async with create_aiohttp_session(
                url, headers=h, timeout=ClientTimeout(total=None, sock_connect=10, sock_read=30)
            ) as (session, proxy):
                async with session.get(url, headers=h, proxy=proxy, allow_redirects=False) as upstream:
                    if upstream.status not in (200, 206, 416):
                        return web.Response(status=502)
                    keep = ("Content-Length", "Content-Range", "Accept-Ranges")
                    response = web.StreamResponse(
                        status=upstream.status, headers={k: upstream.headers[k] for k in keep if k in upstream.headers}
                    )
                    await response.prepare(request)
                    async for block in upstream.content.iter_chunked(65536):
                        await response.write(block)
                    return response
        except (ClientError, TimeoutError, ConnectionError):
            if request.transport is not None:
                request.transport.close()
            return web.Response(status=502)

    app = web.Application()
    app.router.add_get(path, serve, allow_head=False)
    runner = web.AppRunner(app, access_log=None, handler_cancellation=True, shutdown_timeout=1)
    await runner.setup()
    try:
        await web.TCPSite(runner, "127.0.0.1", 0).start()
        yield f"http://127.0.0.1:{runner.addresses[0][1]}{path}"
    finally:
        await runner.cleanup()


@asynccontextmanager
async def _process(*args):
    proc = await asyncio.create_subprocess_exec(
        *args, stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL
    )
    try:
        yield proc
    finally:
        with anyio.CancelScope(shield=True):
            if proc.returncode is None:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
            await proc.communicate()


def _input_options():
    return [
        "-v",
        "error",
        "-protocol_whitelist",
        "http,tcp",
        "-format_whitelist",
        "matroska,webm,mov,mp4,m4a,3gp,3g2,mj2",
        "-rw_timeout",
        "15000000",
        "-probesize",
        "8000000",
        "-analyzeduration",
        "5000000",
    ]


async def _probe(local):
    async with _process(
        "ffprobe",
        *_input_options(),
        "-show_entries",
        "stream=index,codec_type,codec_name,pix_fmt,color_transfer:stream_disposition=attached_pic:format=duration",
        "-of",
        "json",
        local,
    ) as p:
        data, _ = await asyncio.wait_for(p.communicate(), 25)
        if p.returncode:
            raise HTTPException(502, "Cannot probe source (MP4 or Matroska required)")
        info = json.loads(data)
    streams = info.get("streams", [])
    video = next(
        (s for s in streams if s["codec_type"] == "video" and not s.get("disposition", {}).get("attached_pic")), None
    )
    audio = next((s for s in streams if s["codec_type"] == "audio"), None)
    if not video:
        raise HTTPException(422, "No video track")
    return video, audio, float(info.get("format", {}).get("duration") or 0)


def _copy_video(video):
    return video.get("codec_name") == "h264" and video.get("pix_fmt") in ("yuv420p", "yuvj420p")


def _command(local, video, audio, start, gpu):
    copy = _copy_video(video) and not start
    cmd = ["ffmpeg", "-nostdin", *_input_options()]
    if gpu and not copy:
        cmd += ["-vaapi_device", DEVICE]
        if video.get("codec_name") == "hevc":
            cmd += ["-hwaccel", "vaapi", "-hwaccel_output_format", "vaapi"]
    if start:
        cmd += ["-ss", str(start)]
    cmd += ["-i", local, "-map", f"0:{video['index']}", "-map_metadata", "-1", "-map_chapters", "-1"]
    if copy:
        cmd += ["-c:v", "copy"]
    else:
        if gpu:
            vf = "scale_vaapi=format=nv12" if video.get("codec_name") == "hevc" else "format=nv12,hwupload"
            cmd += ["-vf", vf, "-c:v", "h264_vaapi"]
        else:
            cmd += ["-c:v", "libx264", "-threads", "2", "-pix_fmt", "yuv420p", "-preset", "veryfast"]
        cmd += ["-b:v", settings.transcode_video_bitrate, "-g", "48"]
    if audio:
        cmd += ["-map", f"0:{audio['index']}"]
        if audio.get("codec_name") == "aac" and not start:
            cmd += ["-c:a", "copy"]
        else:
            cmd += ["-c:a", "aac", "-ac", "2", "-b:a", str(settings.transcode_audio_bitrate)]
    return cmd + [
        "-movflags",
        "+frag_keyframe+empty_moov+default_base_moof",
        "-frag_duration",
        "1000000",
        "-f",
        "mp4",
        "pipe:1",
    ]


async def _start(stack, local, video, audio, start):
    copy = _copy_video(video) and not start
    modes = [False] if copy or not settings.transcode_prefer_gpu else [True]
    if modes == [True] and settings.ffmpeg_cpu_fallback:
        modes.append(False)
    timed_out = False
    for gpu in modes:
        args = _command(local, video, audio, start, gpu)
        if gpu and not os.access(DEVICE, os.R_OK | os.W_OK):
            continue
        async with AsyncExitStack() as attempt:
            p = await attempt.enter_async_context(_process(*args))
            # Wait for actual media before committing HTTP headers. An encoder
            # can emit an MP4 header and still fail on the first frame.
            prefix = bytearray()
            loop = asyncio.get_running_loop()
            deadline = loop.time() + 25
            try:
                while len(prefix) < 4194304:
                    remaining = deadline - loop.time()
                    if remaining <= 0:
                        raise asyncio.TimeoutError
                    chunk = await asyncio.wait_for(p.stdout.read(65536), remaining)
                    if not chunk:
                        break
                    prefix.extend(chunk)
                    if b"mdat" in prefix:
                        stack.push_async_callback(attempt.pop_all().aclose)
                        log.info(
                            "FFmpeg video=%s audio=%s",
                            args[args.index("-c:v") + 1],
                            args[args.index("-c:a") + 1] if audio else "none",
                        )
                        return p, bytes(prefix)
            except asyncio.TimeoutError:
                timed_out = True
        log.warning("FFmpeg failed before the first fragment (vaapi=%s)", gpu)
    if timed_out:
        raise HTTPException(504, "FFmpeg startup timed out")
    raise HTTPException(503, "No working video encoder")


class _Stream(StreamingResponse):
    async def __call__(self, scope, receive, send):
        try:
            await super().__call__(scope, receive, send)
        finally:
            with anyio.CancelScope(shield=True):
                await self.resources.aclose()


async def stream_mp4(request, url, headers, start, automatic=False):
    if os.name != "posix":
        raise HTTPException(503, "This FFmpeg backend requires POSIX file locks")
    if not math.isfinite(start) or start < 0:
        raise HTTPException(400, "Invalid start time")
    async with AsyncExitStack() as stack:
        await stack.enter_async_context(_slot())
        local = await stack.enter_async_context(_input(url, headers))
        try:
            video, audio, duration = await _probe(local)
        except asyncio.TimeoutError:
            raise HTTPException(504, "Source probe timed out") from None
        if duration and start >= duration:
            raise HTTPException(416, "Start time outside source")
        hdr = video.get("color_transfer") in ("smpte2084", "arib-std-b67")
        if automatic and (
            hdr or (not start and _copy_video(video) and (not audio or audio.get("codec_name") == "aac"))
        ):
            return None
        if hdr:
            raise HTTPException(415, "HDR requires direct play or tone mapping")
        out = {"Cache-Control": "private, no-store", "Accept-Ranges": "none"}
        if duration:
            out["X-Content-Duration"] = str(duration)
        if request.method == "HEAD":
            response = Response(media_type="video/mp4", headers=out)
            del response.headers["content-length"]
            return response
        proc, first = await _start(stack, local, video, audio, start)

        async def chunks():
            yield first
            while chunk := await proc.stdout.read(65536):
                yield chunk
            if await proc.wait():
                raise RuntimeError("FFmpeg stopped during playback")

        response = _Stream(chunks(), media_type="video/mp4", headers=out)
        response.resources = stack.pop_all()
        return response

"""Run inside the image. No external files, credentials or network needed."""

import asyncio
import json
import logging
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

from aiohttp import web
from aiohttp.test_utils import TestServer

from mediaflow_proxy.remuxer.ffmpeg_stream import settings, stream_mp4


async def run(cpu):
    settings.ffmpeg_cpu_fallback = False
    settings.transcode_prefer_gpu = not cpu
    logging.basicConfig(level=logging.INFO)
    with tempfile.TemporaryDirectory() as work:
        source = Path(work) / "sample.mkv"
        target = Path(work) / "result.mp4"
        subprocess.run(
            [
                "ffmpeg",
                "-v",
                "error",
                "-f",
                "lavfi",
                "-i",
                "testsrc2=size=1280x720:rate=25",
                "-f",
                "lavfi",
                "-i",
                "sine=frequency=440",
                "-t",
                "4",
                "-c:v",
                "libx265",
                "-preset",
                "ultrafast",
                "-pix_fmt",
                "yuv420p10le",
                "-x265-params",
                "pools=none:frame-threads=2:log-level=error",
                "-c:a",
                "eac3",
                str(source),
            ],
            check=True,
        )

        async def handler(request):
            return web.FileResponse(source)

        app = web.Application()
        app.router.add_get("/sample.mkv", handler)
        async with TestServer(app) as server:
            response = await stream_mp4(
                SimpleNamespace(method="GET"), str(server.make_url("/sample.mkv")), {}, 0, automatic=True
            )
            try:
                with target.open("wb") as file:
                    async for chunk in response.body_iterator:
                        file.write(chunk)
            finally:
                await response.resources.aclose()
        streams = json.loads(
            subprocess.check_output(
                ["ffprobe", "-v", "error", "-count_frames", "-show_streams", "-of", "json", str(target)]
            )
        )["streams"]
        if (
            [s["codec_name"] for s in streams] != ["h264", "aac"]
            or int(streams[0]["nb_read_frames"]) != 100
            or int(streams[1]["nb_read_frames"]) < 1
        ):
            raise RuntimeError("Unexpected codecs or incomplete stream")
        print("PASS", "CPU" if cpu else "Intel VAAPI", "HEVC Main 10 + EAC3 -> H264 + AAC, 100 frames")


if __name__ == "__main__":
    asyncio.run(run("--cpu" in sys.argv))

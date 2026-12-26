"""Build a clean 1920x1080 30fps h264+aac narrated demo MP4 for Before You Send 2.0.

Uses ONLY isolated Playwright Chromium (zero desktop/bookmarks/personal data),
edge-tts Neural narration (en-US-AndrewNeural), and ffmpeg/ffprobe on PATH (or FFMPEG/FFPROBE env vars).
Outputs to OUT_DIR env var (defaults to <repo>/out_demo).
"""

from __future__ import annotations

import asyncio
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

import edge_tts
from playwright.sync_api import sync_playwright

FFMPEG = os.environ.get("FFMPEG") or shutil.which("ffmpeg") or "ffmpeg"
FFPROBE = os.environ.get("FFPROBE") or shutil.which("ffprobe") or "ffprobe"
REPO_ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = Path(os.environ.get("OUT_DIR", str(REPO_ROOT / "out_demo")))
TMP_DIR = Path(tempfile.gettempdir()) / "bys_v2_demo"
OUT_MP4 = OUT_DIR / "before-you-send-v2-demo-1080p.mp4"
PORT = 3193
URL = f"http://127.0.0.1:{PORT}"
VOICE = "en-US-AndrewNeural"

SEGMENTS = [
    (
        "01_hook",
        "Welcome to Before You Send version 2, a zero-login, deterministic safety brake built for the AWS Amplify Your Ideas Competition.",
        "Hook · Before You Send 2.0 · AWS Amplify Your Ideas Competition",
    ),
    (
        "02_email_hold",
        "Watch one click load a risky email draft. It immediately triggers HOLD on a wrong sender domain, a leaked key with masked evidence, a dot env attachment, and an 18 percent versus 14 percent figure contradiction, complete with a line-by-line Before and After diff.",
        "1 · Email Gate: HOLD + Masked Evidence + Quote-Locked Diff",
    ),
    (
        "03_server_gate",
        "After auto-redacting and approving, the server gate at /api/guardian/execute verifies a short-lived per-instance HMAC check token and accepts the valid dry run with HTTP 200. Tamper with a single recipient after approval, and the server blocks execution with HTTP 409 and issues a SHA-256 PNG receipt card with detected secret formats masked.",
        "2 · Server Gate: HMAC Token · HTTP 200 / 409 · Masked PNG Receipt",
    ),
    (
        "04_share_s3",
        "Next, the Share and Exposure Gate parses Google Drive items and files JSON, catches public folders, sensitive files, ouid link parameters, billing cliffs, and an AWS S3 policy granting Principal star.",
        "3 · Share Gate: Drive Permissions + AWS S3 Policy + Billing Cliffs",
    ),
    (
        "05_submission_uid",
        "In the Submission Gate, normalizing www, query strings, and project colons catches duplicate competition IDs even after renaming, while checking YouTube angle brackets and exact hashtag boundaries.",
        "4 · Submission Gate: Normalized Unique-ID Deduplication",
    ),
    (
        "06_v1_wrap",
        "Finally, the original Quote-Locked AI fact-checker remains on tab four. Before You Send 2.0 runs deterministic rules in server memory with no per-check AI API fee, discloses its exact scope boundary, and is ready for AWS Amplify Gen 3.",
        "5 · Preserved v1 Fact-Checker · Honest Scope · AWS Amplify Gen 3",
    ),
]


async def synth_all() -> list[tuple[str, Path, float, str]]:
    results = []
    for seg_id, text, caption in SEGMENTS:
        mp3 = TMP_DIR / f"{seg_id}.mp3"
        comm = edge_tts.Communicate(text, VOICE, rate="+4%")
        await comm.save(str(mp3))
        probe = subprocess.run(
            [FFPROBE, "-v", "error", "-show_entries", "format=duration", "-of", "json", str(mp3)],
            capture_output=True,
            text=True,
            check=True,
        )
        dur = float(json.loads(probe.stdout)["format"]["duration"])
        results.append((seg_id, mp3, dur, caption))
        print(f"TTS {seg_id}: {dur:.2f}s")
    return results


def wait_for_server(url: str, timeout: float = 35.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2) as resp:
                if resp.status == 200:
                    return
        except Exception:
            pass
        time.sleep(0.3)
    raise RuntimeError("Next.js server failed to start in time")


def wait_until(target_t: float) -> None:
    rem = target_t - time.time()
    if rem > 0:
        time.sleep(rem)


def gentle_wait(page, target_t: float, step_s: float = 2.0) -> None:
    """Sleeps until target_t while gently nudging mouse/scroll so VFR .webm keeps recording fresh frames."""
    tick = 0
    while True:
        rem = target_t - time.time()
        if rem <= 0:
            break
        page.wait_for_timeout(int(min(step_s, rem) * 1000))
        tick += 1
        x = 640 + (tick % 4) * 32
        y = 420 + (tick % 3) * 20
        try:
            page.mouse.move(x, y)
            delta = 2 if tick % 2 == 1 else -2
            page.evaluate(f"window.scrollBy(0, {delta})")
        except Exception:
            pass


def record_video(durations: list[float]) -> Path:
    rec_dir = TMP_DIR / "pw_video"
    rec_dir.mkdir(parents=True, exist_ok=True)

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        context = browser.new_context(
            viewport={"width": 1920, "height": 1080},
            record_video_dir=str(rec_dir),
            record_video_size={"width": 1920, "height": 1080},
        )
        page = context.new_page()
        page.goto(URL, wait_until="networkidle")
        page.wait_for_timeout(400)

        t = time.time()

        # Segment 1: Hook hero
        t += durations[0] + 0.4
        page.evaluate("window.scrollTo({top: 0, behavior: 'smooth'})")
        gentle_wait(page, t)

        # Segment 2: Email preset -> HOLD -> Diff view
        t += durations[1] + 0.4
        page.locator('[data-testid="load-preset-email"]').click()
        page.locator('[data-testid="gate-status-email"]').wait_for(state="visible")
        page.wait_for_timeout(900)
        page.locator('[data-testid="gate-status-email"]').scroll_into_view_if_needed()
        gentle_wait(page, t - durations[1] * 0.45)
        if page.locator('[data-testid="diff-view"]').count() > 0:
            page.locator('[data-testid="diff-view"]').scroll_into_view_if_needed()
        gentle_wait(page, t)

        # Segment 3: Auto-Fix -> Approve -> text receipt -> HTTP 200 -> PNG receipt -> HTTP 409
        t += durations[2] + 0.5
        page.locator('[data-testid="autofix-email"]').click()
        page.wait_for_timeout(500)
        acks = page.locator('[data-testid^="ack-em-"]')
        for i in range(acks.count()):
            acks.nth(i).check()
        page.locator('[data-testid="ack-scope-boundary"]').check()
        page.locator('[data-testid="approve-email"]').click()
        page.locator('[data-testid="receipt-email"]').wait_for(state="visible")
        page.locator('[data-testid="receipt-email"]').scroll_into_view_if_needed()
        gentle_wait(page, min(t - 8.0, time.time() + 4.0))
        page.locator('[data-testid="exec-ok-email"]').click()
        page.locator('[data-testid="exec-result-email"]').wait_for(state="visible")
        page.locator('[data-testid="receipt-png-preview"]').scroll_into_view_if_needed()
        gentle_wait(page, min(t - 3.5, time.time() + 5.0))
        page.locator('[data-testid="exec-tamper-email"]').click()
        page.wait_for_timeout(500)
        page.locator('[data-testid="exec-result-email"]').scroll_into_view_if_needed()
        gentle_wait(page, t)

        # Segment 4: Share Gate (Drive + AWS S3 + billing)
        t += durations[3] + 0.4
        page.evaluate("window.scrollTo({top: 0, behavior: 'smooth'})")
        page.locator('[data-testid="tab-share"]').click()
        page.locator('[data-testid="load-preset-share"]').click()
        page.locator('[data-testid="gate-status-share"]').wait_for(state="visible")
        page.wait_for_timeout(800)
        page.locator('[data-testid="gate-status-share"]').scroll_into_view_if_needed()
        gentle_wait(page, t)

        # Segment 5: Submission Gate (unique ID duplicate)
        t += durations[4] + 0.4
        page.evaluate("window.scrollTo({top: 0, behavior: 'smooth'})")
        page.locator('[data-testid="tab-submission"]').click()
        page.locator('[data-testid="load-preset-submission"]').click()
        page.locator('[data-testid="gate-status-submission"]').wait_for(state="visible")
        page.wait_for_timeout(700)
        page.locator('[data-testid="gate-status-submission"]').scroll_into_view_if_needed()
        gentle_wait(page, t)

        # Segment 6: v1 Fact-Check tab + wrap (render claims IMMEDIATELY, hold comfortably with +1.5s tail)
        t += durations[5] + 0.8
        page.evaluate("window.scrollTo({top: 0, behavior: 'smooth'})")
        page.locator('[data-testid="tab-factcheck"]').click()
        page.get_by_role("button", name="Try an example").click()
        page.get_by_role("button", name="Find the claims").click()
        page.locator(".claim").first.wait_for(state="visible", timeout=15000)
        page.locator(".claim").first.scroll_into_view_if_needed()
        gentle_wait(page, t + 1.5)

        video = page.video
        context.close()
        browser.close()
        return Path(video.path())


def build_audio_track(items: list[tuple[str, Path, float, str]]) -> Path:
    list_file = TMP_DIR / "audio_concat.txt"
    silences = [0.4, 0.4, 0.5, 0.4, 0.4, 0.8]
    parts: list[Path] = []
    for idx, ((seg_id, mp3, _dur, _cap), pad) in enumerate(zip(items, silences)):
        padded = TMP_DIR / f"{seg_id}_pad.wav"
        subprocess.run(
            [
                FFMPEG,
                "-y",
                "-i",
                str(mp3),
                "-af",
                f"apad=pad_dur={pad}",
                "-ar",
                "48000",
                "-ac",
                "2",
                str(padded),
            ],
            check=True,
            capture_output=True,
        )
        parts.append(padded)

    list_file.write_text("\n".join(f"file '{p.as_posix()}'" for p in parts) + "\n", encoding="utf-8")
    out_wav = TMP_DIR / "narration_full.wav"
    subprocess.run(
        [FFMPEG, "-y", "-f", "concat", "-safe", "0", "-i", str(list_file), "-c", "copy", str(out_wav)],
        check=True,
        capture_output=True,
    )
    return out_wav


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    if TMP_DIR.exists():
        shutil.rmtree(TMP_DIR)
    TMP_DIR.mkdir(parents=True, exist_ok=True)

    print("1) Synthesizing Neural TTS narration...")
    tts_items = asyncio.run(synth_all())
    durations = [d for _id, _mp3, d, _cap in tts_items]
    total_nar = sum(durations) + 2.9
    print(f"TOTAL_NARRATION_EST={total_nar:.2f}s")

    print("2) Building unified padded narration WAV...")
    nar_wav = build_audio_track(tts_items)

    print("3) Launching local Next.js production server...")
    server = subprocess.Popen(
        ["node", "node_modules/next/dist/bin/next", "start", "-p", str(PORT), "-H", "127.0.0.1"],
        cwd=str(REPO_ROOT),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env={
            **os.environ,
            "NODE_ENV": "production",
            "GUARDIAN_SERVER_SECRET": os.environ.get("GUARDIAN_SERVER_SECRET") or secrets.token_hex(32),
        },
    )
    try:
        wait_for_server(URL)
        print("4) Recording isolated 1920x1080 Chromium walkthrough...")
        raw_webm = record_video(durations)
        print(f"RAW_WEBM={raw_webm} bytes={raw_webm.stat().st_size}")
    finally:
        if os.name == "nt":
            subprocess.run(["taskkill", "/PID", str(server.pid), "/T", "/F"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        else:
            server.terminate()

    print("5) Encoding 1920x1080 30fps h264+aac + loudnorm + faststart...")
    subprocess.run(
        [
            FFMPEG,
            "-y",
            "-i",
            str(raw_webm),
            "-i",
            str(nar_wav),
            "-map",
            "0:v:0",
            "-map",
            "1:a:0",
            "-vf",
            "tpad=stop_mode=clone:stop_duration=3,scale=1920:1080:flags=lanczos,fps=30,format=yuv420p",
            "-af",
            "loudnorm=I=-16:TP=-1.5:LRA=11",
            "-c:v",
            "libx264",
            "-preset",
            "medium",
            "-crf",
            "22",
            "-c:a",
            "aac",
            "-b:a",
            "192k",
            "-ar",
            "48000",
            "-movflags",
            "+faststart",
            "-shortest",
            str(OUT_MP4),
        ],
        check=True,
        capture_output=True,
    )
    print(f"OUT_MP4={OUT_MP4} bytes={OUT_MP4.stat().st_size}")

    print("6) Running ffprobe / volumedetect / ebur128 / blackdetect / freezedetect...")
    probe = subprocess.run(
        [FFPROBE, "-v", "error", "-show_entries", "format=duration,size:stream=codec_name,width,height,r_frame_rate", "-of", "json", str(OUT_MP4)],
        capture_output=True,
        text=True,
        check=True,
    )
    meta = json.loads(probe.stdout)
    dur = float(meta["format"]["duration"])
    print("FFPROBE=" + json.dumps(meta))

    vol = subprocess.run(
        [FFMPEG, "-i", str(OUT_MP4), "-af", "volumedetect", "-f", "null", os.devnull],
        capture_output=True,
        text=True,
    )
    for line in (vol.stderr or "").splitlines():
        if "mean_volume" in line or "max_volume" in line:
            print("VOL:", line.strip())

    # Last 3s audio check
    last3 = subprocess.run(
        [FFMPEG, "-ss", str(max(0, dur - 3.0)), "-i", str(OUT_MP4), "-af", "volumedetect", "-f", "null", os.devnull],
        capture_output=True,
        text=True,
    )
    for line in (last3.stderr or "").splitlines():
        if "mean_volume" in line or "max_volume" in line:
            print("LAST3S_VOL:", line.strip())

    # Black & freeze frame scan
    bf = subprocess.run(
        [FFMPEG, "-i", str(OUT_MP4), "-vf", "blackdetect=d=0.5:pix_th=0.1,freezedetect=n=0.003:d=15", "-f", "null", os.devnull],
        capture_output=True,
        text=True,
    )
    bf_hits = [ln.strip() for ln in (bf.stderr or "").splitlines() if "black_start" in ln or "freeze_start" in ln]
    print(f"BLACK_FREEZE_HITS={len(bf_hits)}")
    for h in bf_hits[:10]:
        print("  BF:", h)

    # Extract 3 keyframes for visual inspection
    kf_dir = OUT_DIR / "keyframes"
    kf_dir.mkdir(parents=True, exist_ok=True)
    for label, ts in [("kf_15s.png", 15.0), ("kf_mid.png", dur * 0.5), ("kf_end.png", max(1.0, dur - 4.0))]:
        subprocess.run(
            [FFMPEG, "-y", "-ss", f"{ts:.2f}", "-i", str(OUT_MP4), "-frames:v", "1", str(kf_dir / label)],
            check=True,
            capture_output=True,
        )
    print(f"KEYFRAMES_SAVED={kf_dir}")

    # Clean up raw temp files
    shutil.rmtree(TMP_DIR, ignore_errors=True)
    print("DEMO_VIDEO_PIPELINE=PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())

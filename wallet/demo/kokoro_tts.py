#!/usr/bin/env python3
"""Narration with Kokoro-82M (hexgrad/Kokoro-82M, local, CPU). render.py runs this under wallet/demo/.venv:

  .venv/bin/python kokoro_tts.py jobs.json --voice bm_george [--speed 1.0]

jobs.json is a list of {"text": ..., "out": ...}; each text becomes one 24 kHz mono WAV. The model loads once.
"""
import argparse
import json

import numpy as np
import soundfile as sf
from kokoro import KPipeline

SR = 24000


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("jobs")
    ap.add_argument("--voice", default="bm_george")
    ap.add_argument("--speed", type=float, default=1.0)
    a = ap.parse_args()
    # the voice name's first letter is its language: a = American English, b = British English
    pipe = KPipeline(lang_code=a.voice[0], repo_id="hexgrad/Kokoro-82M")
    for job in json.load(open(a.jobs)):
        audio = np.concatenate([r.audio.numpy() for r in pipe(job["text"], voice=a.voice, speed=a.speed)])
        sf.write(job["out"], audio, SR)
        print(f"{len(audio) / SR:5.1f}s  {job['out']}", flush=True)


if __name__ == "__main__":
    main()

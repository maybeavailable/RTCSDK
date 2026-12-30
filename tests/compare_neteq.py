"""按 10 ms 比对独立的上游程序和 SDK，退出码 1 表示尚未达到一致性要求。"""
import argparse
import ctypes
import pathlib
import subprocess
import tempfile
import wave

import numpy as np
from scipy.signal import resample_poly
from pystoi import stoi


def speech(source):
    if source is None:
        # 使用本机 Flite 合成英语语音测试素材，避免下载外部音频。
        flite = ctypes.CDLL("libflite.so.1")
        flite.flite_init()
        slt = ctypes.CDLL("libflite_cmu_us_slt.so.1")
        slt.register_cmu_us_slt.restype = ctypes.c_void_p
        voice = ctypes.c_void_p(slt.register_cmu_us_slt(None))
        text = (b"Please check the sound of this connection. "
                b"The next packet arrived late, but the receiver kept playing the conversation. "
                b"We can hear each other clearly now.")
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory, "voice.wav")
            flite.flite_text_to_speech(text, voice, bytes(path))
            return speech(path)
    with wave.open(str(source), "rb") as f:
        if f.getsampwidth() != 2 or f.getnchannels() != 1:
            raise ValueError("需要单声道有符号 16 位 WAV 文件")
        data = np.frombuffer(f.readframes(f.getnframes()), "<i2")
        return resample_poly(data.astype(float), 16000, f.getframerate())


def network_sequence(frames, pt, profile, seed):
    events = {}
    rng = np.random.default_rng(seed)
    step = 160 if pt in (0, 8, 9) else 320 if pt == 96 else 960
    for i, data in enumerate(frames):
        tick = i * 2
        if profile == "isolated" and i % 64 == 23:
            continue
        if profile == "burst" and i % 64 in range(23, 29):
            continue
        if i and profile == "jitter":
            tick += int(rng.choice([0, 0, 0, 1, 2, 3, 6]))
            if rng.random() < 0.05:
                continue
        if profile == "drift":
            tick += i // 65
        ts = (0xffff0000 + step * i) & 0xffffffff
        events.setdefault(tick, []).append(f"{tick} {(65500+i)%65536} {ts} {pt} {data}")
    for tick in range(len(frames)*2):
        yield from events.get(tick, ())
        yield f"{tick} 0 0 -1 -"


def linear_packets(mono, ms, loss):
    # 各档分包均从同一段语音开始，每次在第 11 个包处模拟单包丢失。
    period = ms // 10
    frames = min(160, len(mono) // (160 * period) * period)
    for tick in range(frames):
        seq = tick // period
        if tick % period == 0 and not (loss and seq % 18 == 10):
            packet = mono[160*tick:160*(tick+period)].astype(">i2").tobytes()
            yield f"{tick} {seq} {160*tick} 96 {packet.hex()}"
        yield f"{tick} 0 0 -1 -"


def controls():
    # 使用周期为 80 个采样点的信号，预先放入 4 个包以隔离到达时间的影响。
    signal = np.rint(6000 * np.sin(np.arange(160 * 32) * np.pi / 40)).astype(">i2")
    packets = signal.reshape(-1, 320)
    patterns = {
        "Stretch": [0]*4 + [5]*2 + [0]*2 + [3]*3 + [0]*2 + [4]*3 + [0]*2,
        "ExpandMerge": [0]*4 + [2]*3 + [1] + [0]*3,
    }
    for name, pattern in patterns.items():
        lines = [f"0 {i} {320*i} 96 {packets[i].tobytes().hex()}" for i in range(4)]
        for i, op in enumerate(pattern):
            if i and i % 2 == 0:
                j = i // 2 + 3
                lines.append(f"{i} {j} {320*j} 96 {packets[j].tobytes().hex()}")
            lines.append(f"{i} 0 0 {-2-op} -")
        yield name, lines, 16000
    # 发送一个 20 毫秒 Opus 静音描述包，200 毫秒处恢复正常大小的静音包。
    lines = ["0 0 0 111 f8"]
    for i in range(28):
        if i >= 20 and i % 2 == 0:
            lines.append(f"{i} {1 + (i-20)//2} {i*480} 111 f8fffe")
        lines.append(f"{i} 0 0 -1 -")
    yield "DTX", lines, 48000


def run(path, commands, fast=False):
    cmd = [path, "--fast"] if fast else [path]
    output = subprocess.check_output(cmd, input=commands.encode())
    rows = [np.fromstring(row, sep=" ") for row in output.splitlines()]
    return np.stack(rows)


def compare(ref, test, original, rate, channels=1):
    if ref.shape != test.shape:
        raise ValueError(f"播放长度不一致 {ref.shape} {test.shape}")
    different = np.count_nonzero(test[:, 0] != ref[:, 0])
    playback = np.count_nonzero(ref[:, 2] != test[:, 2])
    delay = int(np.max(abs(ref[:, 1] - test[:, 1])))
    sync = int(np.max(abs(ref[:, 3] - test[:, 3])))
    x, y = ref[:, 4:], test[:, 4:]
    error = abs(x-y)
    normal = ref[:, 0] == 0
    dsp = np.isin(ref[:, 0], [1, 2, 3, 4, 5, 9])
    noise = np.isin(ref[:, 0], [6, 7, 8])
    peak = int(np.max(error[normal], initial=0))
    # 完全相同的静音信号没有误差。仅在存在非零误差时计算信噪比。
    signal_energy = np.sum(x[dsp]**2)
    error_energy = np.sum(error[dsp]**2)
    snr = np.inf
    if error_energy:
        snr = 10*np.log10(signal_energy / error_energy) if signal_energy else -np.inf
    energy = lambda a: 10*np.log10(np.sum(a[noise]**2, axis=1)+1)
    noise_db = np.max(abs(energy(x)-energy(y)), initial=0)
    def scores(samples):
        source = original[:samples.size].reshape(-1, channels)
        played = samples.reshape(-1, channels)
        return np.array([stoi(a, b, rate) for a, b in zip(source.T, played.T)])

    delta = 0.
    if len(x) >= 100:
        differences = scores(y) - scores(x)
        delta = differences[np.argmax(abs(differences))]
    ok = (playback == different == sync == 0 and delay <= 10 and peak <= 2 and
          snr >= 30 and noise_db <= 3 and abs(delta) <= 0.02)
    print(f"ops={different:3}/{len(x)} ts={playback:3} delay={delay:3}ms sync={sync:3}ms normal={peak:5}LSB "
          f"DSP={snr:6.1f}dB noise={noise_db:4.1f}dB STOI={delta:+.4f} {'PASS' if ok else 'FAIL'}")
    if not ok:
        diverged = np.any(ref != test, axis=1)
        if np.any(diverged):
            tick = int(np.argmax(diverged))
            print(f"  首个数值差异在第 {tick} 拍，参考状态 {ref[tick, :4].astype(int)}，"
                  f"SDK 状态 {test[tick, :4].astype(int)}")
    return ok


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("reference")
    parser.add_argument("sdk")
    parser.add_argument("--wave")
    parser.add_argument("--seed", type=int, default=20261230, help="弱网随机序列的种子")
    parser.add_argument("--extra-seed", type=int, action="append", default=[],
                        help="仅对随机抖动追加测试种子，可重复指定")
    parser.add_argument("--codecs", nargs="+", help="仅运行指定编码或事件的对照")
    parser.add_argument("--save", type=pathlib.Path)
    args = parser.parse_args()
    formats = [
        (96, "L16", 16000, 1), (111, "Opus", 48000, 1),
        (0, "PCMU", 8000, 1), (8, "PCMA", 8000, 1), (9, "G722", 16000, 1),
        (112, "Stereo", 48000, 2), (113, "MultiOpus", 48000, 6),
        (63, "RED", 48000, 1),
    ]
    names = {fmt[1] for fmt in formats} | {"DTMF", "CN", "DTX", "Stretch", "ExpandMerge"}
    selected = set(args.codecs or names)
    if selected - names:
        parser.error(f"未知编码或事件 {selected - names}")
    if args.save:
        args.save.mkdir(exist_ok=True, parents=True)
    results = []
    operations = set()
    ticks = 0
    source = speech(args.wave) if any(f[1] in selected for f in formats) else None

    def check(label, commands, data, rate, channels, fast=False):
        nonlocal ticks
        print(label.ljust(20), end=" ", flush=True)
        ref = run(args.reference, commands, fast)
        test = run(args.sdk, commands, fast)
        ticks += len(ref)
        operations.update(ref[:, 0].astype(int).tolist())
        if args.save:
            np.savez(args.save / f"{label.replace(' ', '-')}.npz", ref=ref, test=test)
        results.append(compare(ref, test, data, rate, channels))

    for pt, name, rate, channels in formats:
        if name not in selected:
            continue
        mono = resample_poly(source, rate, 16000).clip(-32768, 32767)
        mono = mono[:len(mono)//(rate//50)*(rate//50)]
        # 不同声道的采样位置和能量不同，可检测声道交换和错误下混。
        data = np.stack([np.roll(mono, 3*c) * (1 - .08*c) for c in range(channels)],
                        axis=1).astype("<i2").ravel()
        if pt == 96:
            frames = [frame.astype(">i2").tobytes().hex() for frame in data.reshape((-1, 320))]
        else:
            frames = subprocess.check_output([args.sdk, "--encode", str(pt)],
                                              input=data.tobytes()).decode().splitlines()
        profiles = ["startup", "clean", "burst", "jitter", "drift"]
        if pt == 63:
            profiles.append("isolated")
        for profile in profiles:
            packets = frames[:3] if profile == "startup" else frames
            commands = "\n".join(network_sequence(packets, pt, profile, args.seed)) + "\n"
            check(f"{name} {profile}", commands, data, rate, channels)
            if profile == "jitter":
                for seed in dict.fromkeys(args.extra_seed):
                    if seed == args.seed:
                        continue
                    commands = "\n".join(network_sequence(packets, pt, profile, seed)) + "\n"
                    check(f"{name} jitter {seed}", commands, data, rate, channels)
        if pt == 96:
            for ms in (10, 20, 30, 40, 60, 120):
                for loss in (False, True):
                    mode = "loss" if loss else "clean"
                    commands = "\n".join(linear_packets(mono, ms, loss)) + "\n"
                    check(f"L16 {ms}ms {mode}", commands, data, rate, channels)
    for name, pt, payload in [("DTMF", 101, "058a0c80"), ("CN", 105, "28")]:
        if name not in selected:
            continue
        commands = ["0 1 0 96 " + "0000"*320, "0 0 0 -1 -", "1 0 0 -1 -", f"2 2 320 {pt} {payload}"]
        commands.extend(f"{tick} 0 0 -1 -" for tick in range(2, 12))
        wire = "\n".join(commands)+"\n"
        check(name, wire, source, 16000, 1)
        # 继续播放至事件结束。恢复静音的 L16 包，可识别交叉淡入末尾的误差。
        for tick in range(12, 36):
            if tick >= 22 and tick % 2 == 0:
                commands.append(f"{tick} {tick} {160*tick} 96 " + "0000"*320)
            commands.append(f"{tick} 0 0 -1 -")
        check(f"{name} resume", "\n".join(commands)+"\n", source, 16000, 1)
    for name, lines, rate in controls():
        if name in selected:
            check(name, "\n".join(lines)+"\n", None, rate, 1, fast=(name == "Stretch"))
    print(f"{sum(results)}/{len(results)} 通过")
    print(f"主种子 {args.seed}，补充种子 {args.extra_seed}，共 {ticks} 拍，参考操作 {sorted(operations)}")
    if selected == names and operations != set(range(10)):
        print("未覆盖固定版本的全部有效操作")
        return 1
    return int(not all(results))


if __name__ == "__main__":
    raise SystemExit(main())

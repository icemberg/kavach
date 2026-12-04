# Cell 4: one WAV per scene (batch size 1, as in every official example). The first scene plays when it is ready.
# Audio is read and written with soundfile: torchaudio 2.9 hands load/save to TorchCodec, and Colab's
# preinstalled TorchCodec does not match PyTorch 2.9.1 ('Could not load libtorchcodec').
import time
from pathlib import Path
import numpy as np
import soundfile as sf
import torch
import torchaudio
from IPython.display import Audio, display

def _load_with_soundfile(uri, *args, **kwargs):
    data, sr = sf.read(str(uri), dtype='float32', always_2d=True)  # (frames, channels)
    return torch.from_numpy(np.ascontiguousarray(data.T)), sr       # (channels, frames), like torchaudio.load

torchaudio.load = _load_with_soundfile  # the MOSS processor calls torchaudio.load(path) for the reference

SCENES = [
 {
  "id": "01_problem",
  "text": "It is two in the morning, and the pager rings. A Kubernetes cluster can break in many ways: an attack, a pod that crashes, a full disk, a service that stops answering. Today an engineer finds the cause by hand, applies a fix, and hopes that it worked."
 },
 {
  "id": "02_why",
  "text": "Kavach does this on-call job from start to end. It finds the problem, finds the root cause, picks a fix that can be undone, and asks a person to approve it. Then it proves on the live cluster that the fix worked, and it undoes the fix if it did not."
 },
 {
  "id": "03_how",
  "text": "Eighteen detectors read network flows, kernel packet counters, events, logs and metrics. Small Superlinked SIE models classify, extract and rank. When the rules are not sure, an open-weight model on SIE investigates with read-only tools. Every fix comes from a fixed catalogue and passes the guards, a dry run and a person."
 },
 {
  "id": "04_attack",
  "text": "Here a compromised pod scans the shop. Kavach catches it in eight seconds, plans to isolate that pod, and waits for a person. After the fix, it replays the recorded attack against the new policy: one hundred and two of one hundred and two attack flows are now blocked."
 },
 {
  "id": "05_investigator",
  "text": "Now a Service stops answering after someone changed it, and a restart would not help. Inside the cluster, the investigator reads the Service, the pods and the deployment. It finds the exact cause: the selector has a typo, catalgo instead of catalog. It drops the restart and gives a person the exact edit."
 },
 {
  "id": "06_predict",
  "text": "Kavach also predicts. This pod leaks memory. About forty-five seconds before the kernel would kill it, Kavach sees the trend and plans a higher memory limit. When a growing share of connections starts to fail, Kavach warns at twenty-six percent, before the outage."
 },
 {
  "id": "07_safety",
  "text": "Kavach never deletes, and it refuses destructive actions. It also attacks its own guards every few hours with new injection tricks hidden in logs and events. Its own red team found four holes, and we fixed them. If a guard ever gets weaker, every fix waits for a person again."
 },
 {
  "id": "08_results",
  "text": "On the live cluster, Kavach detected or predicted all seventeen faults we caused, with zero false alarms in one hundred and sixty normal checks. Kavach: it fixes what it can prove, and it asks a person when it cannot."
 }
]

out = Path('/content/kavach_narration')
out.mkdir(exist_ok=True)
for k, s in enumerate(SCENES):
    t0 = time.time()
    conversations = [[processor.build_user_message(text=s['text'], reference=['/content/reference.wav'])]]
    batch = processor(conversations, mode='generation')
    with torch.inference_mode():
        outputs = model.generate(input_ids=batch['input_ids'].to(device),
                                 attention_mask=batch['attention_mask'].to(device),
                                 max_new_tokens=4096,  # about 12.5 tokens per second of audio
                                 n_vq_for_inference=32)  # 32 = best quality (4, 8 or 16 are faster)
    message = next(iter(processor.decode(outputs)))
    audio = message.audio_codes_list[0]
    if audio.ndim == 1:
        audio = audio.unsqueeze(0)
    path = out / f"{s['id']}.wav"
    sf.write(str(path), audio.detach().cpu().to(torch.float32).numpy().T, SR)  # (frames, channels)
    print(f"saved {path.name}: {audio.shape[-1] / SR:.1f} s of audio in {time.time() - t0:.0f} s")
    if k == 0:
        display(Audio(str(path)))  # listen: if the voice is wrong, use a cleaner reference in cell 2

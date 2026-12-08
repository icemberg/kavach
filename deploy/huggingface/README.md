---
title: Kavach console preview
emoji: 🛡️
colorFrom: indigo
colorTo: gray
sdk: docker
app_port: 7860
license: apache-2.0
short_description: Kubernetes on-call agent - try the console with stand-in scenes
---

# Kavach console preview

Kavach is an on-call agent for Kubernetes: it detects a problem, diagnoses it, checks the fix with
its guards, asks a person, applies the fix, verifies it, and undoes it if it did not hold.

This Space runs the console **without a cluster**: the scenes are stand-ins, the Guard tools and the
recorded live runs are real. Sign in with one of the throw-away accounts:

| Account | Can |
|---|---|
| `viewer` | watch |
| `operator` | run scenes |
| `approver` | approve or reject fixes |
| `admin` | everything |

Password for all four: `Kavach-preview-2026` (this preview only).

Open the app at its own address, `https://<owner>-<space>.hf.space`. The console refuses to run
inside a frame (a protection against clickjacking), so the frame on the Space page stays empty.

Source, videos and the live-cluster results: <https://github.com/icemberg/kavach>

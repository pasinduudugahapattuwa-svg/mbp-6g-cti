"""Run this ONCE on the Windows laptop (Jupyter: %run export_from_windows.py, or: python export_from_windows.py).

It gathers everything the Ubuntu testbed needs from the Windows work into ONE zip:
  packages/   mbp_cti_pipeline_v1 (W11) and mbp_cti_detector_v2 (W10) code + inputs
  datasets/   the two quantum attack datasets (the testbed replays their held-out jobs)
  models/     quantum detector v2 trained exactly as in the W11 notebook (200,000 rows, seed 42), its batch threshold,
              feature baseline and the list of training rows (so the replay never uses a job the model was trained on)
  results/    your Windows results (W10 quantum_results, W11 pipeline_results) for side-by-side comparison
  env_windows.json  Python and package versions (Ubuntu installs the same versions)
  sha256sums.txt    checksums; Ubuntu step 07 verifies them

Edit the four paths below, then run. Takes about 3 to 6 minutes (mostly the CSV read and model training).
"""
import os, sys, json, time, shutil, hashlib, platform, zipfile, importlib

PIPELINE_DIR = r"C:\Users\YOUR_NAME\mbp_cti_pipeline_v1"      # unzipped W11 package (has cti_pipeline.py)
DETECTOR_DIR = r"C:\Users\YOUR_NAME\mbp_cti_detector_v2"      # unzipped W10 package (optional; None to skip)
DATA_DIR = r"C:\Users\YOUR_NAME\Downloads"                    # folder with the two quantum CSV files
OUT_DIR = r"C:\Users\YOUR_NAME\mbp_transfer_to_ubuntu"        # created; the zip is written next to it
SAMPLE_ROWS, SEED = 200_000, 42                               # as in your W10/W11 runs
COPY_DATASETS = True                                          # False: copy the two CSVs by USB yourself into datasets/

CSV = ["quantum_attack_balanced_1M_dataset.csv", "quantum_attack_unbalanced_1M_dataset.csv"]
SKIP_DIRS = {".ipynb_checkpoints", "__pycache__"}


def sha256(path, block=1 << 22):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(block), b""): h.update(chunk)
    return h.hexdigest()


def copytree(src, dst):
    shutil.copytree(src, dst, ignore=lambda d, names: [n for n in names if n in SKIP_DIRS], dirs_exist_ok=True)


def main():
    t0 = time.time()
    assert os.path.exists(os.path.join(PIPELINE_DIR, "cti_pipeline.py")), "set PIPELINE_DIR"
    for c in CSV: assert os.path.exists(os.path.join(DATA_DIR, c)), f"missing {c} in DATA_DIR"
    if os.path.exists(OUT_DIR): shutil.rmtree(OUT_DIR)
    for d in ("packages", "datasets", "models", "results"): os.makedirs(os.path.join(OUT_DIR, d))

    print("1/5 copying code and your results")
    copytree(PIPELINE_DIR, os.path.join(OUT_DIR, "packages", "mbp_cti_pipeline_v1"))
    if DETECTOR_DIR and os.path.isdir(DETECTOR_DIR):
        copytree(DETECTOR_DIR, os.path.join(OUT_DIR, "packages", "mbp_cti_detector_v2"))
    for name, d in (("w11_pipeline_results", os.path.join(PIPELINE_DIR, "pipeline_results")),
                    ("w10_quantum_results", os.path.join(DETECTOR_DIR or "", "quantum_results"))):
        if os.path.isdir(d): copytree(d, os.path.join(OUT_DIR, "results", name))

    print("2/5 package versions")
    pk = {}
    for m, dist in (("numpy", "numpy"), ("pandas", "pandas"), ("sklearn", "scikit-learn"), ("scipy", "scipy"),
                    ("matplotlib", "matplotlib"), ("stix2", "stix2"), ("joblib", "joblib")):
        try: pk[dist] = importlib.import_module(m).__version__
        except Exception: pk[dist] = None
    env = {"python": platform.python_version(), "os": platform.platform(), "packages": pk,
           "exported": time.strftime("%Y-%m-%dT%H:%M:%S"), "sample_rows": SAMPLE_ROWS, "seed": SEED}
    json.dump(env, open(os.path.join(OUT_DIR, "env_windows.json"), "w"), indent=2)
    print("  ", env["python"], pk)

    print("3/5 training quantum detector v2 exactly as in the W11 notebook")
    sys.path.insert(0, PIPELINE_DIR)
    import joblib
    import quantum_data as qd, quantum_features as qf, quantum_detector as qdt, event_sources as es
    bal = qd.load(os.path.join(DATA_DIR, CSV[0]), SAMPLE_ROWS, SEED); tr, va, te = qd.split(bal, SEED)
    fe = qf.BaselineFeatures().fit(tr)
    model = qdt.train(fe.transform(tr), tr.attack_type.values, seed=0)
    pa_va = qdt.p_attack(model, fe.transform(va))
    thr = es.batch_threshold(pa_va, va.attack_type.values, k=20)
    ev = qdt.evaluate(model, fe.transform(te), te.attack_type.values)
    pack = {"model": model, "features": fe, "batch_threshold": thr, "k": 20, "classes": list(model.classes_),
            "detector": qdt.VERSION, "trained_on": CSV[0], "sample_rows": SAMPLE_ROWS, "seed": SEED,
            "used_rows": sorted(set(tr.source_row) | set(va.source_row)),      # never replay these
            "test_rows": sorted(te.source_row), "test_macro_f1": ev["macro_f1"], "test_accuracy": ev["accuracy"],
            "versions": pk, "python": env["python"]}
    joblib.dump(pack, os.path.join(OUT_DIR, "models", "quantum_detector_v2.joblib"), compress=3)
    json.dump({k: pack[k] for k in ("batch_threshold", "k", "classes", "detector", "trained_on", "sample_rows", "seed",
                                    "test_macro_f1", "test_accuracy", "versions", "python")},
              open(os.path.join(OUT_DIR, "models", "quantum_detector_v2_meta.json"), "w"), indent=2)
    print(f"   macro F1 {ev['macro_f1']:.3f}, accuracy {ev['accuracy']:.3f}, batch threshold {thr:.3f}")

    print("4/5 datasets")
    if COPY_DATASETS:
        for c in CSV: shutil.copy2(os.path.join(DATA_DIR, c), os.path.join(OUT_DIR, "datasets", c))
    else:
        print("   COPY_DATASETS=False: put the two CSV files into datasets/ on Ubuntu before step 07")

    print("5/5 checksums and zip")
    lines = []
    for root, _, files in os.walk(OUT_DIR):
        for f in files:
            p = os.path.join(root, f); rel = os.path.relpath(p, OUT_DIR).replace("\\", "/")
            lines.append(f"{sha256(p)}  {rel}")
    if not COPY_DATASETS:
        lines += [f"{sha256(os.path.join(DATA_DIR, c))}  datasets/{c}" for c in CSV]
    open(os.path.join(OUT_DIR, "sha256sums.txt"), "w", newline="\n").write("\n".join(sorted(lines, key=lambda x: x[66:])) + "\n")
    zpath = OUT_DIR.rstrip("\\/") + ".zip"
    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as z:
        for root, _, files in os.walk(OUT_DIR):
            for f in files:
                p = os.path.join(root, f)
                z.write(p, os.path.join("mbp_transfer_to_ubuntu", os.path.relpath(p, OUT_DIR)))
    print(f"Done in {time.time() - t0:.0f} s -> {zpath} ({os.path.getsize(zpath) / 1e6:.0f} MB)")
    print("Copy this zip to the Ubuntu laptop (USB drive, scp, or OneDrive) and run: scripts/07_python_env.sh <zip>")


if __name__ == "__main__":
    main()

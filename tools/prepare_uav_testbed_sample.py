import csv
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "datasets" / "Dataset_T-ITS.csv"
OUTPUT = ROOT / "frontend" / "samples" / "uav-testbed-sample.jsonl"
SOURCE_ID = "uamughal_uav_testbed"
TAKE_PER_CLASS = 12
TARGETS = {"benign", "DoS", "DoS attack", "Replay", "evil_twin", "FDI"}
selected = {label: 0 for label in TARGETS}
records = []

with SOURCE.open("r", newline="", encoding="utf-8-sig") as stream:
    reader = csv.reader(stream)
    header = None
    for row in reader:
        if row and row[0] in ("timestamp_c", "timestamp_p") and "class" in row:
            header = row
            continue
        if not header or len(row) != len(header):
            continue
        record = dict(zip(header, row))
        label = record.get("class", "")
        if label not in TARGETS or selected[label] >= TAKE_PER_CLASS:
            continue
        dataset_type = "network_traffic" if "frame.number" in header else "flight_state"
        records.append({
            "drone_id": "UAV-TESTBED",
            "event_type": dataset_type,
            "message": f"Published UAV testbed record; dataset ground-truth class={label}.",
            "dataset_source": SOURCE_ID,
            "dataset_class": label,
            "raw": record,
        })
        selected[label] += 1

if any(count != TAKE_PER_CLASS for count in selected.values()):
    raise SystemExit(f"Dataset did not contain the expected balanced classes: {selected}")
OUTPUT.write_text("".join(json.dumps(item, ensure_ascii=False) + "\n" for item in records), encoding="utf-8")
print(f"Wrote {len(records)} published records to {OUTPUT}")

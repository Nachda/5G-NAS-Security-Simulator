"""Dashboard Flask : suivi en direct des simulations UE ↔ gNodeB."""
from flask import Flask, render_template, request, jsonify, Response, stream_with_context
from threading import Thread, Lock
from uuid import uuid4
import time
import json
from network.simulation import run_simulation
from attacks.attack_simulation import run_modification_only, run_replay_only

app = Flask(__name__)
RUNS = {}
RUNS_LOCK = Lock()


def _append_event(run_id, event):
    with RUNS_LOCK:
        if run_id in RUNS:
            RUNS[run_id]["events"].append(event)
            RUNS[run_id]["updated_at"] = time.time()


def _execute(run_id, scenario):
    functions = {"network": run_simulation, "modification": run_modification_only, "replay": run_replay_only}
    try:
        result = functions[scenario](visual_delay=0.28, on_event=lambda event: _append_event(run_id, event))
        with RUNS_LOCK:
            RUNS[run_id]["result"] = result
            RUNS[run_id]["status"] = "completed"
            RUNS[run_id]["updated_at"] = time.time()
    except Exception as exc:
        app.logger.exception("Échec du scénario %s", scenario)
        with RUNS_LOCK:
            RUNS[run_id]["status"] = "failed"
            RUNS[run_id]["error"] = str(exc)
            RUNS[run_id]["updated_at"] = time.time()


@app.get("/")
def index():
    return render_template("index.html")


@app.post("/api/run/<scenario>")
def start_scenario(scenario):
    if scenario not in {"network", "modification", "replay"}:
        return jsonify({"success": False, "error": "Scénario inconnu."}), 404
    run_id = str(uuid4())
    with RUNS_LOCK:
        RUNS[run_id] = {"status": "running", "scenario": scenario, "result": None,
                        "events": [], "error": None, "created_at": time.time(), "updated_at": time.time()}
    Thread(target=_execute, args=(run_id, scenario), daemon=True).start()
    return jsonify({"success": True, "run_id": run_id, "scenario": scenario}), 202


@app.get("/api/run/<run_id>")
def get_run(run_id):
    with RUNS_LOCK:
        run = RUNS.get(run_id)
        if run is None:
            return jsonify({"success": False, "error": "Simulation introuvable."}), 404
        snapshot = dict(run)
    result = snapshot.get("result") or {}
    events = snapshot.get("events", [])
    return jsonify({"success": True, "status": snapshot["status"], "scenario": snapshot["scenario"],
        "events": events, "result": result if snapshot["status"] == "completed" else None,
        "error": snapshot.get("error")})


@app.get("/api/run/<run_id>/stream")
def stream_run(run_id):
    """Diffuse les événements réels du canal sous forme de Server-Sent Events."""
    with RUNS_LOCK:
        if run_id not in RUNS:
            return jsonify({"success": False, "error": "Simulation introuvable."}), 404

    @stream_with_context
    def generate():
        index = 0
        while True:
            with RUNS_LOCK:
                run = RUNS.get(run_id)
                if run is None:
                    yield "event: error\ndata: {\"error\":\"Simulation introuvable.\"}\n\n"
                    return
                events = list(run["events"])
                status = run["status"]
            while index < len(events):
                event = events[index]
                payload = json.dumps(event, ensure_ascii=False, separators=(",", ":"))
                yield f"id: {index + 1}\ndata: {payload}\n\n"
                index += 1
            if status in {"completed", "failed"}:
                done_payload = json.dumps({"status": status})
                yield f"event: done\ndata: {done_payload}\n\n"
                return
            yield ": keep-alive\n\n"
            time.sleep(0.08)

    return Response(generate(), mimetype="text/event-stream", headers={
        "Cache-Control": "no-cache", "X-Accel-Buffering": "no", "Connection": "keep-alive"
    })


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False, threaded=True)

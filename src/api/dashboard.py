"""Optional NetShield dashboard. Run uvicorn src.api.dashboard:app."""
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import Depends
from fastapi.responses import FileResponse
from sqlalchemy import case, func
from sqlalchemy.orm import Session

from src.api.app import app, active_monitors
from src.database.connection import get_db
from src.database.models import Alert, DetectionHistory


@app.get("/dashboard", include_in_schema=False)
def dashboard():
    return FileResponse(Path(__file__).with_name("dashboard.html"), media_type="text/html", headers={"Cache-Control": "no-store"})


@app.get("/dashboard/stats")
def dashboard_stats(db: Session = Depends(get_db)):
    """Database-wide classification counts and the last 12 UTC minute buckets."""
    rows = db.query(DetectionHistory.attack_type, func.count(DetectionHistory.id)).group_by(DetectionHistory.attack_type).all()
    classes = {str(label): int(count) for label, count in rows}
    total = sum(classes.values())
    benign = sum(n for label, n in classes.items() if label.casefold() == "benign")
    now = datetime.now(timezone.utc)
    # Original models use UTC timestamps; SQLite stores them without timezone offsets.
    end_minute = now.replace(second=0, microsecond=0, tzinfo=None)
    starts = [end_minute - timedelta(minutes=i) for i in range(11, -1, -1)]
    t = DetectionHistory.timestamp
    columns = [func.coalesce(func.sum(case(((t >= start) & (t < start + timedelta(minutes=1)), 1), else_=0)), 0) for start in starts]
    counts = db.query(*columns).filter(t >= starts[0], t < end_minute + timedelta(minutes=1)).one()
    return {
        "total_records": total,
        "benign_records": benign,
        "flagged_records": total - benign,
        "total_alerts": int(db.query(func.count(Alert.id)).scalar() or 0),
        "classes": classes,
        "activity": [{"minute": start.replace(tzinfo=timezone.utc).isoformat(), "count": int(count)} for start, count in zip(starts, counts)],
        "generated_at": now.isoformat(),
    }


@app.get("/dashboard/monitor-status")
def dashboard_monitor_status():
    """Observe backend threads rather than assuming POST start succeeded."""
    return {"monitors": [
        {"interface": interface, "running": monitor.is_running() and not monitor.stop_event.is_set(),
         "thread_alive": monitor.is_running(), "packets": monitor.packet_count,
         "records": monitor.processed_flows}
        for interface, monitor in active_monitors.copy().items()
    ]}

import csv
import io
from datetime import datetime, timedelta, timezone
from flask import Blueprint, jsonify, Response, request
from sqlalchemy import select, func
from .database import Session
from .models import Flow

analytics_api = Blueprint("analytics", __name__, url_prefix="/api/analytics")

@analytics_api.get("/summary")
def summary():
    hours = request.args.get("hours", default=24, type=int)
    if hours not in (1, 6, 24, 168):
        return jsonify(error="Unsupported time range"), 400
    end = datetime.now(timezone.utc)
    start = end - timedelta(hours=hours)
    condition = (Flow.created_at >= start, Flow.created_at <= end)
    with Session() as db:
        totals = db.execute(select(func.count(Flow.id), func.coalesce(func.sum(Flow.packets),0), func.coalesce(func.sum(Flow.bytes_total),0)).where(*condition)).one()
        def grouped(column):
            return [{"name":str(k), "flows":int(n), "bytes":int(b)} for k,n,b in db.execute(select(column,func.count(Flow.id),func.sum(Flow.bytes_total)).where(*condition).group_by(column).order_by(func.sum(Flow.bytes_total).desc()).limit(10))]
        step = timedelta(hours=hours/12)
        timeline = []
        for i in range(12):
            left = start + step*i
            right = left + step
            n,b = db.execute(select(func.count(Flow.id),func.coalesce(func.sum(Flow.bytes_total),0)).where(Flow.created_at>=left,Flow.created_at<right)).one()
            timeline.append({"time":left.isoformat(),"flows":int(n),"bytes":int(b)})
        return jsonify(hours=hours, flows=int(totals[0]), packets=int(totals[1]), bytes=int(totals[2]), protocols=grouped(Flow.protocol), sources=grouped(Flow.source_ip), ports=grouped(Flow.destination_port), timeline=timeline)

@analytics_api.get("/export")
def export():
    fields = ("id","sensor_id","source_ip","destination_ip","protocol","source_port","destination_port","packets","bytes_total","duration_seconds","created_at")
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(fields)
    with Session() as db:
        for row in db.scalars(select(Flow).order_by(Flow.id.desc()).limit(10000)):
            writer.writerow([getattr(row,k) for k in fields])
    return Response(out.getvalue(), mimetype="text/csv", headers={"Content-Disposition":"attachment; filename=netguard-flows.csv","Cache-Control":"no-store"})

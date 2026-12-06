from io import BytesIO
from datetime import datetime, timedelta, timezone
from flask import Blueprint, jsonify, request, send_file
from sqlalchemy import select, func
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from .database import Session
from .models import Flow, Alert
from .alert_review import AlertReview

report_api = Blueprint("reports", __name__, url_prefix="/api/reports")

@report_api.get("/pdf")
def pdf():
    hours = request.args.get("hours", default=24, type=int)
    if hours not in (1,6,24,168):
        return jsonify(error="Unsupported time range"), 400
    end = datetime.now(timezone.utc)
    start = end - timedelta(hours=hours)
    flow_filter = (Flow.created_at >= start, Flow.created_at < end)
    alert_filter = (Alert.created_at >= start, Alert.created_at < end)
    styles = getSampleStyleSheet()
    story = [Paragraph("NetGuard | Network Intelligence", styles["Title"]),
             Paragraph("Network activity and security review", styles["Heading2"]),
             Paragraph(f"UTC period: {start:%Y-%m-%d %H:%M:%S} to {end:%Y-%m-%d %H:%M:%S}", styles["Normal"]), Spacer(1,12)]
    def table(title, headers, rows, widths):
        story.append(Paragraph(title, styles["Heading2"]))
        data = [headers] + [[str(v) for v in row] for row in rows]
        if not rows:
            story.append(Paragraph("No records in this period.", styles["Normal"]))
            return
        t = Table(data, colWidths=widths, repeatRows=1)
        t.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#14263b")),("TEXTCOLOR",(0,0),(-1,0),colors.white),("FONTNAME",(0,0),(-1,0),"Helvetica-Bold"),("FONTSIZE",(0,0),(-1,-1),9),("BOTTOMPADDING",(0,0),(-1,-1),7),("TOPPADDING",(0,0),(-1,-1),7),("ROWBACKGROUNDS",(0,1),(-1,-1),[colors.white,colors.HexColor("#edf3f7")])]))
        story.extend([t,Spacer(1,10)])
    with Session() as db:
        n,p,b = db.execute(select(func.count(Flow.id),func.coalesce(func.sum(Flow.packets),0),func.coalesce(func.sum(Flow.bytes_total),0)).where(*flow_filter)).one()
        a = db.scalar(select(func.count(Alert.id)).where(*alert_filter))
        table("Activity summary",["Metric","Value"],[("Stored flow records",n),("Packets",p),("IP bytes",b),("Model findings",a)],[260,180])
        for title,col in [("Protocols",Flow.protocol),("Top source IPs",Flow.source_ip),("Top destination ports",Flow.destination_port)]:
            rows = db.execute(select(col,func.count(Flow.id),func.sum(Flow.bytes_total)).where(*flow_filter).group_by(col).order_by(func.sum(Flow.bytes_total).desc()).limit(10)).all()
            table(title,["Group","Flow records","IP bytes"],rows,[220,100,120])
        status = func.coalesce(AlertReview.status,"open")
        severity = func.coalesce(AlertReview.severity,"unassigned")
        for title,col in [("Current review status",status),("Current assigned severity",severity)]:
            rows = db.execute(select(col,func.count(Alert.id)).select_from(Alert).outerjoin(AlertReview,AlertReview.alert_id==Alert.id).where(*alert_filter).group_by(col)).all()
            table(title,["Category","Findings"],rows,[260,180])
    story.append(Paragraph("Scope: stored directional flow records by ingestion time and model findings by creation time. Review status reflects the current administrative assessment. Findings are not confirmed attacks. Zero findings does not establish network safety; live AI inference is not enabled.",styles["Normal"]))
    out=BytesIO()
    def footer(canvas, doc):
        canvas.setFont("Helvetica",8)
        canvas.setFillColor(colors.HexColor("#526579"))
        canvas.drawString(54,32,"NetGuard | Research prototype")
        canvas.drawRightString(A4[0]-54,32,f"Page {doc.page}")
    SimpleDocTemplate(out,pagesize=A4,rightMargin=54,leftMargin=54,topMargin=48,bottomMargin=48,title="NetGuard Network Report").build(story,onFirstPage=footer,onLaterPages=footer)
    out.seek(0)
    return send_file(out,mimetype="application/pdf",as_attachment=True,download_name="netguard-network-report.pdf",max_age=0)

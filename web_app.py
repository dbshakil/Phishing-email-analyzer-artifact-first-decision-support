"""Web interface for the phishing email analyzer."""

import json
import os
import re
import tempfile
import uuid
from datetime import datetime, timezone
from email.utils import parseaddr
from email import policy
from email.parser import BytesParser
from pathlib import Path
from typing import Dict, List, Tuple

from flask import Flask, abort, redirect, render_template, request, url_for
from werkzeug.utils import secure_filename

from phish_analyzer import PhishingAnalyzer


app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 20 * 1024 * 1024  # 20MB request limit
app.config["SECRET_KEY"] = os.environ.get("PHISH_ANALYZER_SECRET", "phish-analyzer-dev-secret")

MAX_SINGLE_FILE_BYTES = 8 * 1024 * 1024
MAX_TOTAL_UPLOAD_BYTES = 18 * 1024 * 1024
RECORDS_FILE = Path(__file__).resolve().parent / "records" / "analysis_records.jsonl"


def parse_headers(raw_headers: str) -> Dict[str, str]:
    """Parse user-provided headers in key:value or key=value format with folded lines."""
    headers = {}
    if not raw_headers:
        return headers

    current_key = ""
    current_value_parts: List[str] = []

    def _commit_current() -> None:
        nonlocal current_key, current_value_parts
        if not current_key:
            return
        value = " ".join(part.strip() for part in current_value_parts if part.strip()).strip()
        if value:
            if current_key in headers and headers[current_key] != value:
                headers[current_key] = f"{headers[current_key]}\n{value}"
            else:
                headers[current_key] = value
        current_key = ""
        current_value_parts = []

    for line in raw_headers.splitlines():
        stripped = line.strip()
        if not stripped:
            _commit_current()
            continue

        if line[:1].isspace() and current_key:
            current_value_parts.append(stripped)
            continue

        _commit_current()

        if ":" in stripped:
            key, value = stripped.split(":", 1)
        elif "=" in stripped:
            key, value = stripped.split("=", 1)
        else:
            continue

        key = key.strip().lower()
        value = value.strip()
        if key and value:
            current_key = key
            current_value_parts = [value]

    _commit_current()

    return headers


def inspect_upload_sizes(files) -> Tuple[int, int]:
    """Return total upload bytes and largest file bytes without consuming streams."""
    total_size = 0
    largest_size = 0
    for file_storage in files:
        if not file_storage or not file_storage.filename:
            continue
        try:
            stream = file_storage.stream
            current_pos = stream.tell()
            stream.seek(0, os.SEEK_END)
            size = stream.tell()
            stream.seek(current_pos)
        except Exception:
            size = 0

        total_size += size
        if size > largest_size:
            largest_size = size

    return total_size, largest_size


def build_analysis_meta(email_data: Dict, results: Dict, report: str) -> Dict:
    """Build metadata used for export and audit trail UI blocks."""
    analyst_review = results.get("analyst_review", {}) if isinstance(results, dict) else {}
    evidence_summary = {
        "headers_count": len(email_data.get("headers", {})),
        "attachments_count": len(email_data.get("attachments", [])),
        "urls_count": len(results.get("analyses", {}).get("urls", {}).get("urls_found", [])),
    }

    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "analyst_decision": analyst_review.get("decision", ""),
        "applied_override": analyst_review.get("applied_override", ""),
        "report_length": len(report or ""),
        "evidence_summary": evidence_summary,
    }


def build_score_explanation(results: Dict) -> List[Dict]:
    """Build weighted score contribution details and top drivers."""
    analyses = results.get("analyses", {}) if isinstance(results, dict) else {}
    weights = {
        "sender": 0.20,
        "subject": 0.12,
        "body": 0.20,
        "urls": 0.18,
        "attachments": 0.20,
        "headers": 0.10,
    }

    contribution_rows = []
    for component, weight in weights.items():
        component_score = int(analyses.get(component, {}).get("risk_score", 0))
        weighted_points = round(component_score * weight, 2)
        contribution_rows.append(
            {
                "component": component,
                "weight": weight,
                "raw_score": component_score,
                "weighted_points": weighted_points,
            }
        )

    contribution_rows.sort(key=lambda row: row["weighted_points"], reverse=True)
    return contribution_rows


def persist_analysis_record(email_data: Dict, results: Dict, report: str, analysis_meta: Dict) -> str:
    """Persist analysis output to a local record file for audit-style review."""
    RECORDS_FILE.parent.mkdir(parents=True, exist_ok=True)

    record_id = str(uuid.uuid4())
    record = {
        "id": record_id,
        "timestamp": analysis_meta.get("timestamp"),
        "sender": email_data.get("sender", ""),
        "subject": email_data.get("subject", ""),
        "risk_level": results.get("risk_level", "Unknown"),
        "risk_score": results.get("overall_risk_score", 0),
        "analyst_review": results.get("analyst_review", {}),
        "evidence": analysis_meta.get("evidence_summary", {}),
        "payload": {
            "sender": email_data.get("sender", ""),
            "subject": email_data.get("subject", ""),
            "body": email_data.get("body", ""),
            "headers": email_data.get("headers", {}),
            "attachments": email_data.get("attachments", []),
        },
        "results": results,
        "report": report,
    }

    with open(RECORDS_FILE, "a", encoding="utf-8") as record_file:
        record_file.write(json.dumps(record, ensure_ascii=True) + "\n")

    return record_id


def load_analysis_records(limit: int = 50) -> List[Dict]:
    """Load most recent analysis records from disk."""
    if not RECORDS_FILE.exists():
        return []

    items: List[Dict] = []
    with open(RECORDS_FILE, "r", encoding="utf-8") as record_file:
        for line in record_file:
            line = line.strip()
            if not line:
                continue
            try:
                items.append(json.loads(line))
            except json.JSONDecodeError:
                continue

    items.reverse()
    return items[:limit]


def load_analysis_record(record_id: str) -> Dict | None:
    """Load a single persisted analysis record by id."""
    if not RECORDS_FILE.exists():
        return None

    with open(RECORDS_FILE, "r", encoding="utf-8") as record_file:
        for line in record_file:
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if record.get("id") == record_id:
                return record

    return None


@app.route("/records", methods=["GET"])
def records():
    """Render persistent analysis records in a dedicated tab view."""
    return render_template("records.html", records=load_analysis_records())


@app.route("/results/<record_id>", methods=["GET", "POST"])
def result_page(record_id: str):
    """Render a saved analysis result and allow analyst review re-runs."""
    record = load_analysis_record(record_id)
    if not record:
        abort(404)

    if request.method == "POST":
        analyst_review = {
            "decision": request.form.get("analyst_decision", "").strip().lower(),
            "notes": request.form.get("analyst_notes", "").strip(),
        }
        email_data = dict(record.get("payload", {}))
        email_data["analyst_review"] = analyst_review

        analyzer = PhishingAnalyzer(use_external_services=False)
        results = analyzer.analyze_email(email_data)
        report = analyzer.generate_report(results)
        analysis_meta = build_analysis_meta(email_data, results, report)
        new_record_id = persist_analysis_record(email_data, results, report, analysis_meta)
        return redirect(url_for("result_page", record_id=new_record_id))

    return render_template(
        "results.html",
        record=record,
        results=record.get("results", {}),
        report=record.get("report", ""),
        payload_preview=json.dumps(record.get("payload", {}), indent=2),
        analysis_meta={
            "timestamp": record.get("timestamp", ""),
            "evidence_summary": record.get("evidence", {}),
            "applied_override": record.get("analyst_review", {}).get("applied_override", ""),
        },
        score_explanation=build_score_explanation(record.get("results", {})),
    )


def save_uploaded_files(files) -> (List[str], Dict[str, str], str):
    """Persist uploaded files to a temp directory for read-only analysis."""
    temp_dir = tempfile.mkdtemp(prefix="phish_analyzer_")
    attachment_names = []
    attachment_paths = {}

    for file_storage in files:
        if not file_storage or not file_storage.filename:
            continue

        safe_name = secure_filename(Path(file_storage.filename).name)
        if not safe_name:
            continue

        destination = Path(temp_dir) / safe_name
        file_storage.save(destination)

        attachment_names.append(safe_name)
        attachment_paths[safe_name] = str(destination)

    return attachment_names, attachment_paths, temp_dir


def cleanup_temp_files(temp_dir: str) -> None:
    """Delete uploaded temporary files after analysis."""
    if not temp_dir or not os.path.isdir(temp_dir):
        return

    for root, dirs, files in os.walk(temp_dir, topdown=False):
        for name in files:
            try:
                os.remove(os.path.join(root, name))
            except OSError:
                pass
        for name in dirs:
            try:
                os.rmdir(os.path.join(root, name))
            except OSError:
                pass

    try:
        os.rmdir(temp_dir)
    except OSError:
        pass


def _save_bytes_attachment(temp_dir: str, file_name: str, content: bytes) -> (str, str):
    """Save extracted attachment bytes with a unique name in temp storage."""
    safe_name = secure_filename(Path(file_name).name) or "attachment.bin"
    destination = Path(temp_dir) / safe_name

    if destination.exists():
        stem = destination.stem
        suffix = destination.suffix
        index = 1
        while destination.exists():
            destination = Path(temp_dir) / f"{stem}_{index}{suffix}"
            index += 1

    with open(destination, "wb") as file_obj:
        file_obj.write(content)

    return destination.name, str(destination)


def _merge_headers(base: Dict[str, str], extra: Dict[str, str]) -> Dict[str, str]:
    """Merge header dictionaries while preserving values from both sources."""
    merged = dict(base)
    for key, value in extra.items():
        if key in merged and merged[key] != value:
            merged[key] = f"{merged[key]}\n{value}"
        else:
            merged[key] = value
    return merged


def _extract_eml_content(file_path: str, temp_dir: str) -> Dict:
    """Extract sender, subject, body, headers, and attachments from .eml files."""
    with open(file_path, "rb") as file_obj:
        message = BytesParser(policy=policy.default).parse(file_obj)

    body = ""
    body_part = message.get_body(preferencelist=("plain", "html"))
    if body_part is not None:
        content = body_part.get_content()
        body = content if isinstance(content, str) else str(content)
    elif message.get_content_type() in {"text/plain", "text/html"}:
        content = message.get_content()
        body = content if isinstance(content, str) else str(content)

    headers = {}
    for key, value in message.items():
        header_key = key.strip().lower()
        if not header_key:
            continue
        if header_key in headers:
            headers[header_key] = f"{headers[header_key]}\n{value.strip()}"
        else:
            headers[header_key] = value.strip()

    attachment_names: List[str] = []
    attachment_paths: Dict[str, str] = {}
    for index, part in enumerate(message.iter_attachments(), start=1):
        file_name = part.get_filename() or f"attachment_{index}.bin"
        payload = part.get_payload(decode=True)
        if payload is None:
            raw_payload = part.get_payload()
            if isinstance(raw_payload, str):
                payload = raw_payload.encode("utf-8", errors="ignore")
            else:
                continue

        saved_name, saved_path = _save_bytes_attachment(temp_dir, file_name, payload)
        attachment_names.append(saved_name)
        attachment_paths[saved_name] = saved_path

    return {
        "sender": str(message.get("from", "")).strip(),
        "subject": str(message.get("subject", "")).strip(),
        "body": body.strip(),
        "headers": headers,
        "attachments": attachment_names,
        "attachment_paths": attachment_paths,
    }


def _extract_msg_content(file_path: str, temp_dir: str) -> Dict:
    """Extract sender, subject, body, headers, and attachments from .msg files."""
    try:
        import extract_msg
    except ImportError as exc:
        raise RuntimeError(
            "MSG parsing requires the extract-msg package. Install dependencies from requirements.txt."
        ) from exc

    message = extract_msg.Message(file_path)

    raw_headers = (message.header or "").strip()
    parsed_headers = parse_headers(raw_headers)

    attachment_names: List[str] = []
    attachment_paths: Dict[str, str] = {}
    for index, attachment in enumerate(message.attachments, start=1):
        file_name = (
            getattr(attachment, "longFilename", None)
            or getattr(attachment, "shortFilename", None)
            or f"attachment_{index}.bin"
        )
        payload = getattr(attachment, "data", b"")
        if payload is None:
            continue
        if isinstance(payload, str):
            payload = payload.encode("utf-8", errors="ignore")
        if not isinstance(payload, (bytes, bytearray)):
            continue

        saved_name, saved_path = _save_bytes_attachment(temp_dir, file_name, bytes(payload))
        attachment_names.append(saved_name)
        attachment_paths[saved_name] = saved_path

    sender = (getattr(message, "sender", "") or "").strip()
    subject = (getattr(message, "subject", "") or "").strip()
    body = (getattr(message, "body", "") or "").strip()

    return {
        "sender": sender,
        "subject": subject,
        "body": body,
        "headers": parsed_headers,
        "attachments": attachment_names,
        "attachment_paths": attachment_paths,
    }


def extract_uploaded_email_content(
    attachment_names: List[str], attachment_paths: Dict[str, str], temp_dir: str
) -> Dict:
    """Parse uploaded .eml/.msg files and merge extracted content for analysis."""
    merged = {
        "sender": "",
        "subject": "",
        "body": "",
        "headers": {},
        "attachments": [],
        "attachment_paths": {},
    }

    for name in attachment_names:
        suffix = Path(name).suffix.lower()
        if suffix not in {".eml", ".msg"}:
            continue

        file_path = attachment_paths.get(name)
        if not file_path:
            continue

        extracted = (
            _extract_eml_content(file_path, temp_dir)
            if suffix == ".eml"
            else _extract_msg_content(file_path, temp_dir)
        )

        if not merged["sender"] and extracted["sender"]:
            merged["sender"] = extracted["sender"]
        if not merged["subject"] and extracted["subject"]:
            merged["subject"] = extracted["subject"]

        if extracted["body"]:
            merged["body"] = (
                f"{merged['body']}\n\n{extracted['body']}".strip()
                if merged["body"]
                else extracted["body"]
            )

        merged["headers"] = _merge_headers(merged["headers"], extracted["headers"])
        merged["attachments"].extend(extracted["attachments"])
        merged["attachment_paths"].update(extracted["attachment_paths"])

    return merged


@app.route("/", methods=["GET", "POST"])
def index():
    error = ""
    validation_errors = {}

    form_data = {
        "use_external_services": False,
    }

    if request.method == "POST":
        form_data["use_external_services"] = request.form.get("use_external_services") == "on"
        uploaded_files = request.files.getlist("attachments")
        selected_files = [f for f in uploaded_files if f and f.filename]

        if not selected_files:
            validation_errors["attachments"] = "Upload at least one attachment to analyze."

        total_upload_size, largest_file_size = inspect_upload_sizes(selected_files)
        if largest_file_size > MAX_SINGLE_FILE_BYTES:
            validation_errors["attachments"] = (
                "A file exceeds 8MB. Upload smaller files or split evidence."
            )
        elif total_upload_size > MAX_TOTAL_UPLOAD_BYTES:
            validation_errors["attachments"] = (
                "Total upload size exceeds 18MB. Reduce files and retry."
            )

        if request.content_length and request.content_length > app.config["MAX_CONTENT_LENGTH"]:
            validation_errors["attachments"] = "Request exceeds 20MB limit."

        temp_dir = ""
        if not validation_errors:
            try:
                attachment_names, attachment_paths, temp_dir = save_uploaded_files(selected_files)

                extracted_email_content = extract_uploaded_email_content(
                    attachment_names, attachment_paths, temp_dir
                )

                regular_attachment_names = [
                    name
                    for name in attachment_names
                    if Path(name).suffix.lower() not in {".eml", ".msg"}
                ]
                regular_attachment_paths = {
                    name: attachment_paths[name]
                    for name in regular_attachment_names
                    if name in attachment_paths
                }

                final_attachments = regular_attachment_names + extracted_email_content["attachments"]
                final_attachment_paths = {
                    **regular_attachment_paths,
                    **extracted_email_content["attachment_paths"],
                }

                email_data = {
                    "sender": extracted_email_content["sender"],
                    "subject": extracted_email_content["subject"],
                    "body": extracted_email_content["body"],
                    "headers": extracted_email_content["headers"],
                    "attachments": final_attachments,
                    "attachment_paths": final_attachment_paths,
                }

                analyzer = PhishingAnalyzer(
                    use_external_services=form_data["use_external_services"]
                )
                results = analyzer.analyze_email(email_data)
                report = analyzer.generate_report(results)
                analysis_meta = build_analysis_meta(email_data, results, report)
                record_id = persist_analysis_record(email_data, results, report, analysis_meta)
                return redirect(url_for("result_page", record_id=record_id))
            except Exception as exc:
                error = f"Analysis failed: {exc}"
            finally:
                cleanup_temp_files(temp_dir)

    return render_template(
        "index.html",
        error=error,
        validation_errors=validation_errors,
        form_data=form_data,
    )


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8080, debug=True)

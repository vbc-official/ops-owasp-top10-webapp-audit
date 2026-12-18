#!/usr/bin/env python3
"""Python runner and input validator for ops-owasp-top10-webapp-audit."""

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

SKILL_SPEC: Dict[str, Any] = json.loads(r"""{
  "id": "435",
  "slug": "ops-owasp-top10-webapp-audit",
  "title": "Kiểm toán bảo mật ứng dụng Web/API theo danh mục OWASP Top 10",
  "description": "Thực hiện rà soát và đánh giá lỗ hổng bảo mật ứng dụng Web và REST/GraphQL API theo chuẩn OWASP Top 10 (2021) kết hợp OWASP API Security Top 10: kiểm tra phân quyền (IDOR/BOLA), tiêm nhiễm (SQLi/XSS), cấu hình sai và lộ thông tin nhạy cảm.",
  "category": "Hạ tầng Cloud, VPS, DevOps & SecOps",
  "language": "vi",
  "nd30Compliant": false,
  "inputsRequired": [
    {
      "field": "Phạm vi kiểm toán (Scope)",
      "detail": "URL môi trường Staging/Test, danh sách API endpoints (OpenAPI/Swagger/Postman) và các vai trò người dùng (Admin, User, Guest)."
    },
    {
      "field": "Quyền truy cập mã nguồn (White-box/Grey-box)",
      "detail": "Kho lưu trữ Git để kết hợp rà soát code tĩnh (SAST) và kiểm thử động (DAST)."
    },
    {
      "field": "Tài khoản thử nghiệm đa vai trò",
      "detail": "Tối thiểu 2 tài khoản User thông thường khác nhau để kiểm tra chéo IDOR/BOLA và 1 tài khoản Admin."
    },
    {
      "field": "Thỏa thuận giới hạn kiểm thử",
      "detail": "Chỉ thực hiện trên môi trường Staging hoặc khung giờ được phép, không chạy tool quét gây DoS Production."
    }
  ],
  "workflowSteps": [
    {
      "stepTitle": "Kiểm tra A01 Broken Access Control & API BOLA/IDOR",
      "actions": [
        "Thử dùng token của User A gọi các API xem/sửa/xóa tài nguyên của User B bằng cách thay đổi ID hoặc UUID trong URL/Body.",
        "Kiểm tra leo thang đặc quyền (Privilege Escalation): dùng token User thường gọi các endpoint /admin/* hoặc gửi thêm trường role: 'admin' vào payload (Mass Assignment)."
      ]
    },
    {
      "stepTitle": "Kiểm tra A02 Cryptographic Failures & A07 Authentication",
      "actions": [
        "Xác minh mật khẩu được băm bằng Argon2id hoặc bcrypt (không dùng MD5/SHA1), JWT dùng thuật toán mạnh (HS256 secret đủ dài hoặc RS256) và có kiểm tra hạn sử dụng (exp).",
        "Kiểm tra cookie phiên đăng nhập có đủ cờ HttpOnly, Secure, SameSite; xác minh API đăng nhập/OTP có giới hạn số lần thử."
      ]
    },
    {
      "stepTitle": "Kiểm tra A03 Injection (SQLi, NoSQLi, XSS, Command Injection)",
      "actions": [
        "Rà soát toàn bộ truy vấn DB trong mã nguồn xem có dùng Parameterized Query / ORM chuẩn hay nối chuỗi trực tiếp; kiểm tra lỗ hổng NoSQL injection ($ne, $gt).",
        "Kiểm thử đầu vào hiển thị ra HTML/PDF/Email để phát hiện Stored/Reflected XSS và kiểm tra các hàm gọi shell hệ thống (exec, spawn)."
      ]
    },
    {
      "stepTitle": "Kiểm tra A05 Security Misconfiguration, A06 Vulnerable Components & A10 SSRF",
      "actions": [
        "Kiểm tra CORS (không để Access-Control-Allow-Origin: * đi kèm Allow-Credentials: true), tắt chế độ debug/stack trace trên Production, kiểm tra file .env/.git bị lộ.",
        "Rà soát các tính năng tải ảnh từ URL, webhook, xuất PDF từ HTML xem có thể bị lợi dụng quét mạng nội bộ / metadata cloud (169.254.169.254 - SSRF) hay không."
      ]
    },
    {
      "stepTitle": "Tổng hợp báo cáo lỗ hổng theo mức độ rủi ro và hướng dẫn vá lỗi",
      "actions": [
        "Phân loại từng phát hiện theo mức độ Critical / High / Medium / Low kèm bằng chứng tái hiện (Request/Response) và vị trí file code.",
        "Đề xuất phương án khắc phục cụ thể cho từng lỗi và lập lịch kiểm thử lại (Retest) sau khi đội dev vá xong."
      ]
    }
  ],
  "rules": [
    "Nguyên tắc Kiểm tra phân quyền: Mọi endpoint không công khai bắt buộc phải kiểm tra đồng thời Authentication (bạn là ai) và Authorization (bạn có quyền sở hữu bản ghi này không).",
    "Không bao giờ tin tưởng dữ liệu từ phía client (kể cả giá tiền, vai trò, user_id trong body); luôn lấy user_id từ session/JWT đã xác thực ở server.",
    "Chỉ thực hiện quét tự động (OWASP ZAP, Nuclei) trên môi trường Staging hoặc khi có sự đồng ý bằng văn bản."
  ],
  "pitfalls": [
    "Chỉ kiểm tra bảo mật ở giao diện Frontend (ẩn nút bấm Admin) mà quên kiểm tra phân quyền ở tầng API Backend.",
    "Chống SQL Injection ở hầu hết API nhưng lại sót chức năng sắp xếp/tìm kiếm động (ORDER BY $sortField) nối chuỗi trực tiếp.",
    "Trả về toàn bộ object User (gồm cả passwordHash, otpSecret, internalNotes) trong API response."
  ],
  "checklist": [
    "Bảng kiểm toán đối chiếu đủ 10 nhóm OWASP Top 10 cho ứng dụng mục tiêu.",
    "Danh sách lỗ hổng phát hiện kèm mức độ nghiêm trọng, cách tái hiện và giải pháp sửa code.",
    "Xác nhận không còn lỗi Critical/High (đặc biệt IDOR, SQLi, lộ secrets, thiếu auth).",
    "Báo cáo kiểm thử lại (Retest) sau khi đội phát triển hoàn tất bản vá."
  ]
}""")


def build_template() -> Dict[str, str]:
    """Create starter JSON keyed by every required field."""
    return {item["field"]: "" for item in SKILL_SPEC["inputsRequired"]}


def validate_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Validate input JSON against required fields."""
    missing: List[str] = []
    present: List[str] = []
    for item in SKILL_SPEC["inputsRequired"]:
        field = item["field"]
        val = payload.get(field)
        if val is None or (isinstance(val, str) and not val.strip()):
            missing.append(field)
        else:
            present.append(field)
    total = len(SKILL_SPEC["inputsRequired"])
    score = round((len(present) / total) * 100, 1) if total else 100.0
    return {
        "skill": SKILL_SPEC["slug"],
        "ready": len(missing) == 0,
        "readinessPercent": score,
        "presentFields": present,
        "missingFields": missing,
    }


def render_runbook(payload: Dict[str, Any]) -> str:
    """Render structured Markdown runbook from supplied inputs."""
    lines = [
        f"# Runbook: [{SKILL_SPEC['id']}] {SKILL_SPEC['title']}",
        f"- Category: {SKILL_SPEC['category']}",
        "",
        "## Provided Inputs",
    ]
    for item in SKILL_SPEC["inputsRequired"]:
        field = item["field"]
        lines.append(f"- **{field}**: {payload.get(field, '<missing>')}")
    lines.append("")
    lines.append("## Workflow Steps")
    for idx, step in enumerate(SKILL_SPEC["workflowSteps"], start=1):
        lines.append(f"{idx}. **{step['stepTitle']}**")
        for act in step["actions"]:
            lines.append(f"   - {act}")
    lines.append("")
    lines.append("## Checklist")
    for chk in SKILL_SPEC["checklist"]:
        lines.append(f"- [ ] {chk}")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=f"Runner for {SKILL_SPEC['slug']}")
    parser.add_argument("--info", action="store_true")
    parser.add_argument("--checklist", action="store_true")
    parser.add_argument("--template", metavar="FILE")
    parser.add_argument("--validate", metavar="FILE")
    parser.add_argument("--runbook", metavar="FILE")
    args = parser.parse_args()

    if args.template:
        out_path = Path(args.template)
        out_path.write_text(json.dumps(build_template(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"Wrote starter input template to {out_path}")
        return 0
    if args.validate:
        data = json.loads(Path(args.validate).read_text(encoding="utf-8"))
        report = validate_payload(data)
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if report["ready"] else 2
    if args.runbook:
        data = json.loads(Path(args.runbook).read_text(encoding="utf-8"))
        print(render_runbook(data))
        return 0
    if args.checklist:
        for idx, chk in enumerate(SKILL_SPEC["checklist"], start=1):
            print(f"{idx}. [ ] {chk}")
        return 0

    print(json.dumps({
        "id": SKILL_SPEC["id"],
        "slug": SKILL_SPEC["slug"],
        "title": SKILL_SPEC["title"],
        "category": SKILL_SPEC["category"],
        "requiredInputCount": len(SKILL_SPEC["inputsRequired"]),
        "workflowStepCount": len(SKILL_SPEC["workflowSteps"]),
    }, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())

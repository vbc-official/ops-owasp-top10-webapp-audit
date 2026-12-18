#!/usr/bin/env bash
set -euo pipefail

SKILL_ID="435"
SKILL_SLUG="ops-owasp-top10-webapp-audit"
REPO_URL="https://github.com/vbc-official/ops-owasp-top10-webapp-audit.git"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

show_help() {
  cat <<EOF
Usage: bash scripts/quickstart.sh [--info | --inputs | --checklist | --template FILE | --validate FILE | --install DIR]
Skill: [${SKILL_ID}] ${SKILL_SLUG}
EOF
}

show_info() {
  printf 'Skill ID: %s\n' "${SKILL_ID}"
  printf 'Slug:     %s\n' "${SKILL_SLUG}"
  printf 'Repo:     %s\n' "${REPO_URL}"
}

show_inputs() {
  printf 'Required inputs for %s:\n' "${SKILL_SLUG}"
  printf '  - %s: %s\n' "Phạm vi kiểm toán (Scope)" "URL môi trường Staging/Test, danh sách API endpoints (OpenAPI/Swagger/Postman) và các vai trò người dùng (Admin, User, Guest)."
  printf '  - %s: %s\n' "Quyền truy cập mã nguồn (White-box/Grey-box)" "Kho lưu trữ Git để kết hợp rà soát code tĩnh (SAST) và kiểm thử động (DAST)."
  printf '  - %s: %s\n' "Tài khoản thử nghiệm đa vai trò" "Tối thiểu 2 tài khoản User thông thường khác nhau để kiểm tra chéo IDOR/BOLA và 1 tài khoản Admin."
  printf '  - %s: %s\n' "Thỏa thuận giới hạn kiểm thử" "Chỉ thực hiện trên môi trường Staging hoặc khung giờ được phép, không chạy tool quét gây DoS Production."
}

show_checklist() {
  printf 'Verification checklist for %s:\n' "${SKILL_SLUG}"
  printf '%s\n' "1. [ ] Bảng kiểm toán đối chiếu đủ 10 nhóm OWASP Top 10 cho ứng dụng mục tiêu."
  printf '%s\n' "2. [ ] Danh sách lỗ hổng phát hiện kèm mức độ nghiêm trọng, cách tái hiện và giải pháp sửa code."
  printf '%s\n' "3. [ ] Xác nhận không còn lỗi Critical/High (đặc biệt IDOR, SQLi, lộ secrets, thiếu auth)."
  printf '%s\n' "4. [ ] Báo cáo kiểm thử lại (Retest) sau khi đội phát triển hoàn tất bản vá."
}

MODE="${1:---info}"
case "${MODE}" in
  --help|-h) show_help ;;
  --info) show_info ;;
  --inputs) show_inputs ;;
  --checklist) show_checklist ;;
  --template)
    OUT_FILE="${2:-input-template.json}"
    if command -v python >/dev/null 2>&1; then python "${SCRIPT_DIR}/run_skill.py" --template "${OUT_FILE}"; else node "${SCRIPT_DIR}/validate_skill.js" --template "${OUT_FILE}"; fi
    ;;
  --validate)
    IN_FILE="${2:?Missing input JSON file path}"
    if command -v python >/dev/null 2>&1; then python "${SCRIPT_DIR}/run_skill.py" --validate "${IN_FILE}"; else node "${SCRIPT_DIR}/validate_skill.js" --validate "${IN_FILE}"; fi
    ;;
  --install)
    TARGET_DIR="${2:-.agents/skills/${SKILL_SLUG}}"
    git clone "${REPO_URL}" "${TARGET_DIR}"
    ;;
  *)
    show_help
    exit 1
    ;;
esac

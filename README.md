# 🔒 초보자용 서버 보안 점검 (elementary_server_check)

클라우드 서버(GCP, AWS)를 처음 만든 개발자·일반인을 위한 보안 점검 도구입니다.
서버 설정을 **읽기만** 하고 아무것도 바꾸지 않습니다.

## 빠른 실행 (서버에서 한 줄)

Ubuntu 서버의 SSH 창에 아래 명령을 붙여넣으세요.

```bash
curl -fsSL https://raw.githubusercontent.com/yuhawsu/elementary_server_check/main/server_check.py -o server_check.py && sudo python3 server_check.py
```

- 항상 최신 버전을 받아서 기존 파일을 덮어씁니다.
- 실행이 끝나면 `scan_result.json` 결과 파일이 만들어집니다.

> 💡 인터넷에서 받은 스크립트를 sudo로 실행하기 전에는 내용을 한 번 확인하는 습관이 좋습니다.
> `less server_check.py`로 읽어볼 수 있습니다.

## 결과 보기

점검이 끝나면 파일 두 개가 만들어집니다.

| 파일 | 용도 |
|---|---|
| `scan_report.html` | **더블클릭하면 바로 열리는 결과 화면** (점수, 위험 이유, 해결 명령어) |
| `scan_result.json` | 결과 데이터 원본 |

1. SSH 창의 **파일 다운로드**에 `/home/내아이디/scan_report.html`을 넣어 내려받습니다.
2. 내려받은 파일을 더블클릭하면 브라우저에서 결과 화면이 열립니다.
3. 위험 항목을 고친 뒤 다시 실행해서 ✅로 바뀌는지 확인합니다.

`scan_report.html`을 만들려면 서버가 인터넷에 연결되어 있어야 합니다. 만들지 못했다면
[결과 보기 페이지](https://yuhawsu.github.io/elementary_server_check/)에 `scan_result.json`을 직접 올리면 됩니다.
결과 파일은 브라우저 안에서만 읽고, 어디에도 전송되지 않습니다.

## 점검 항목

| 구분 | 항목 |
|---|---|
| 필수 | SSH root 로그인, SSH 비밀번호 로그인, 서버 방화벽, 열린 포트·Docker 공개 포트, 외부에 열린 DB, 민감 파일(.env 등), 보안 업데이트, 위험한 계정, 디버그 모드 |
| 권장 | 관리 페이지 노출, 웹쉘 의심 파일, 예시·약한 비밀번호, 프론트엔드 코드의 비밀 키 |

클라우드 콘솔의 방화벽 규칙, Supabase 같은 외부 서비스 설정은 서버 안에서 볼 수 없어 점검하지 않습니다.

## 자주 겪는 문제

- **sudo가 "I'm afraid I can't do that"으로 거부됨:** 브라우저 SSH 창을 닫고 다시 접속하세요.
- **ufw를 켤 때:** 반드시 `sudo ufw allow OpenSSH`를 먼저 실행하세요. 순서가 바뀌면 접속이 끊깁니다.

## 지원 환경

Ubuntu 22.04 이상 (Python 3.6 이상), GCP Compute Engine에서 테스트했습니다.

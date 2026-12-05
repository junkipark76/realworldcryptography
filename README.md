# Real-World Cryptography 예제 코드

David Wong의 『Real-World Cryptography』(Manning, 2021) 내용을 Python으로 직접 구현해 보는 저장소입니다.
암호 연산은 [`cryptography`](https://cryptography.io) 라이브러리를 사용하고, 테스트는 `pytest`로 실행합니다.

> 학습용 코드입니다. 실서비스에 그대로 쓰지 마세요.

## 환경 구성

Python 3.10 이상이 필요합니다.

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
pytest
```

[uv](https://docs.astral.sh/uv/)를 쓴다면:

```bash
uv venv && uv pip install -r requirements-dev.txt
uv run pytest
```

## 구성

| 폴더 | 장 | 주제 |
|---|---|---|
| **1부 암호 기본 요소** | | |
| `part1/ch02_hash_functions` | 2 | 해시 함수 |
| `part1/ch03_mac` | 3 | 메시지 인증 코드 |
| `part1/ch04_authenticated_encryption` | 4 | 인증 암호화 |
| `part1/ch05_key_exchange` | 5 | 키 교환 |
| `part1/ch06_asymmetric_hybrid_encryption` | 6 | 비대칭·하이브리드 암호화 |
| `part1/ch07_signatures` | 7 | 서명과 영지식 증명 |
| `part1/ch08_randomness_secrets` | 8 | 무작위성과 비밀 |
| **2부 프로토콜** | | |
| `part2/ch09_secure_transport` | 9 | 보안 전송 |
| `part2/ch10_e2ee` | 10 | 종단 간 암호화 |
| `part2/ch11_user_authentication` | 11 | 사용자 인증 |
| `part2/ch12_cryptocurrency` | 12 | 암호화폐 |
| `part2/ch13_hardware_cryptography` | 13 | 하드웨어 암호 |
| `part2/ch14_post_quantum` | 14 | 포스트 양자 암호 |
| `part2/ch15_next_gen_crypto` | 15 | 차세대 암호 |
| `part2/ch16_when_crypto_fails` | 16 | 암호가 실패할 때 |

각 장 폴더에는 예제 코드(`*.py`)와 테스트(`test_*.py`)를 함께 둡니다.
`tests/`에는 환경 확인용 테스트가 있습니다.

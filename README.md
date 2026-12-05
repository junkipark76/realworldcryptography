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

## 장별 안내

각 장 폴더의 README에 핵심 개념, 예제·공격 시연 설명, 실행 방법을 정리했습니다.

| 장 | 주제 | 주요 예제·공격 시연 |
|---|---|---|
| **1부 암호 기본 요소** | | |
| [2](part1/ch02_hash_functions/) | 해시 함수 | 순수 SHA-256, 커밋먼트, 생일 충돌, SHAKE, scrypt |
| [3](part1/ch03_mac/) | 메시지 인증 코드 | HMAC, 재전송 방지, 길이 확장 공격 |
| [4](part1/ch04_authenticated_encryption/) | 인증 암호화 | ECB 패턴 노출, CBC+HMAC, AES-GCM·ChaCha20-Poly1305, nonce 재사용 |
| [5](part1/ch05_key_exchange/) | 키 교환 | FFDH·X25519·ECDH, 소부분군 공격, 중간자 공격 |
| [6](part1/ch06_asymmetric_hybrid_encryption/) | 비대칭·하이브리드 암호화 | 교과서 RSA 가변성, RSA-OAEP, X25519+AEAD 하이브리드 |
| [7](part1/ch07_signatures/) | 서명과 영지식 증명 | Ed25519·ECDSA·RSA-PSS, 슈노르, 순수 ECDSA, nonce 재사용 키 복구 |
| [8](part1/ch08_randomness_secrets/) | 무작위성과 비밀 | CSPRNG vs `random`, HKDF, XOR·샤미르 비밀 분산 |
| **2부 프로토콜** | | |
| [9](part2/ch09_secure_transport/) | 보안 전송 | TLS 1.3(인증서 검증), Noise XX 핸드셰이크 |
| [10](part2/ch10_e2ee/) | 종단 간 암호화 | 안전 번호, TOFU, X3DH, Double Ratchet |
| [11](part2/ch11_user_authentication/) | 사용자 인증 | HOTP/TOTP, 오프라인 사전 공격, SPAKE2, WebAuthn 피싱 방지 |
| [12](part2/ch12_cryptocurrency/) | 암호화폐 | 머클 증명, 작업 증명 체인, 이중 지불·변조 탐지 |
| [13](part2/ch13_hardware_cryptography/) | 하드웨어 암호 | HSM·TPM 시뮬레이션, 타이밍 공격, RSA-CRT 결함 주입 |
| [14](part2/ch14_post_quantum/) | 포스트 양자 암호 | 쇼어 뼈대, Lamport·WOTS·머클 서명, LWE, ML-KEM·ML-DSA |
| [15](part2/ch15_next_gen_crypto/) | 차세대 암호 | MPC·PSI, Paillier, 장난감 FHE, R1CS→QAP |
| [16](part2/ch16_when_crypto_fails/) | 암호가 실패할 때 | 패딩 오라클, nonce 재사용, JWT 알고리즘 혼동, 공유 소수 RSA |

## 구성과 실행

- 각 장 폴더에는 예제 코드(`*.py`)와 테스트(`test_*.py`)가 함께 있습니다. 예제는 테스트로 실행합니다.
- 장 폴더는 패키지가 아니며, `pyproject.toml`의 `pythonpath`로 테스트가 모듈을 import합니다. 앞 장의 코드를 재사용하는 곳이 있습니다(예: 3장 → 2장 `sha256_pure`, 11·15장 → 5장 MODP 그룹, 16장 → 4장 PKCS#7).
- `tests/`에는 환경 확인용 테스트가 있습니다.

```bash
pytest                                   # 전체
pytest part2/ch16_when_crypto_fails -v   # 한 장만
pytest -k "nonce_reuse" -v               # 이름으로 골라 실행
```

ML-KEM/ML-DSA 테스트(14장)는 이를 지원하는 `cryptography` 버전에서만 실행되고, 아니면 skip됩니다.

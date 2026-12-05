# 3장 메시지 인증 코드(MAC)

## 핵심 개념
- **MAC**: 공유 키로 메시지에 태그를 붙여 무결성과 출처를 보장한다. 기밀성은 주지 않는다.
- **HMAC**: 해시 함수로 안전하게 만든 MAC. 해시를 두 번 중첩해 길이 확장 공격을 막는다.
- **상수 시간 비교**: 태그를 `==`로 비교하면 첫 불일치 지점에서 멈춰 타이밍으로 태그가 샌다. `hmac.compare_digest`를 쓴다(13장 타이밍 공격 참고).
- **재전송 공격**: 유효한 메시지를 그대로 다시 보내는 공격. 카운터나 nonce를 MAC 대상에 포함해 막는다.
- **길이 확장 공격**: `SHA256(key || msg)` 같은 순진한 MAC은 키를 몰라도 `msg || padding || extra`의 유효한 태그를 만들 수 있다.

## 파일
| 파일 | 내용 |
|---|---|
| `mac.py` | `hmac_tag`/`hmac_verify`(상수 시간 비교), 카운터 기반 `ReplayProtectedChannel`, 취약한 `naive_mac`과 `length_extension_forge`(2장 `sha256_pure` 재사용). |

## 테스트가 보여 주는 것
| 테스트 | 시연 내용 |
|---|---|
| `test_hmac_matches_stdlib_and_verifies` | `cryptography`의 HMAC이 표준 라이브러리 `hmac`과 같고, 변조된 메시지는 거부된다. |
| `test_replay_is_rejected` | 이미 받은 패킷을 그대로 다시 보내면 수신 측이 카운터 불일치로 거부한다. |
| `test_length_extension_breaks_naive_mac` | **공격 시연**: 키 없이 `user=alice&role=user` 뒤에 `&role=admin`을 붙인 메시지의 유효한 `naive_mac` 태그를 만든다. HMAC에서는 같은 공격이 실패한다. |

## 실행
```bash
pytest part1/ch03_mac -v
```

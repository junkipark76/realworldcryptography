# 11장 사용자 인증

## 핵심 개념
- **비밀번호의 문제**: 재사용, 피싱, 서버 유출. 서버는 2장의 느린 비밀번호 해시로 저장해야 한다.
- **일회용 비밀번호(OTP)**: HOTP(RFC 4226)는 카운터, TOTP(RFC 6238)는 시간(30초 단위)을 HMAC에 넣어 6~8자리 코드를 만든다. 시계 오차를 위해 앞뒤 창을 허용한다.
- **순진한 챌린지–응답의 한계**: `H(password || challenge)`를 엿들은 공격자는 오프라인 사전 공격으로 비밀번호를 찾는다.
- **PAKE(SPAKE2)**: 비밀번호를 그룹 원소로 바꿔 DH 메시지를 가린다. 엿들어도 오프라인 공격이 불가능하고, 능동 공격자도 세션 한 번에 비밀번호 하나만 시험할 수 있다. 키 확인(confirmation) 태그로 같은 키를 얻었는지 확인한다.
- **WebAuthn/FIDO2**: 사이트(RP ID)별 키 쌍을 인증기에 두고, 서버 챌린지와 **origin**에 서명한다. 피싱 사이트로 중계하면 origin이 달라 실패한다. 서명 카운터로 인증기 복제를 탐지한다.

## 파일
| 파일 | 내용 |
|---|---|
| `user_auth.py` | `hotp`/`totp`/`totp_verify`, `naive_challenge_response`/`offline_dictionary_attack`, 5장 MODP 그룹 위의 `Spake2`(`hash_to_group`으로 M·N 생성), WebAuthn 방식의 `Authenticator`/`RelyingParty`(P-256 ECDSA). |

## 테스트가 보여 주는 것
| 테스트 | 시연 내용 |
|---|---|
| `test_hotp_rfc4226_vectors`, `test_totp_rfc6238_vectors` | RFC 공식 테스트 벡터(SHA-1, SHA-256)와 일치. |
| `test_totp_window` | 30초 차이는 허용, 120초 차이는 거부. |
| `test_naive_challenge_response_falls_to_offline_dictionary_attack` | **공격 시연**: 엿들은 챌린지·응답으로 사전에서 비밀번호를 찾아낸다. |
| `test_spake2_same_password_agrees_and_confirms` | 같은 비밀번호면 같은 키와 키 확인 성공. |
| `test_spake2_wrong_password_fails_confirmation` | 틀린 비밀번호로 접속한 공격자는 키 확인에서 실패. |
| `test_spake2_messages_hide_password` | 같은 비밀번호여도 메시지가 매번 다르다. |
| `test_spake2_rejects_invalid_element` | 잘못된 그룹 원소(1)를 거부. |
| `test_webauthn_login` | 등록 후 챌린지 서명으로 로그인. |
| `test_webauthn_phishing_relay_fails` | **공격 시연**: 피싱 사이트가 진짜 챌린지를 중계해도 origin이 달라 검증 실패. |
| `test_webauthn_replay_and_counter` | 같은 assertion을 재사용하면 챌린지 불일치·카운터 역행으로 거부. |

## 실행
```bash
pytest part2/ch11_user_authentication -v
```

# 10. SKT 등록: 첫 시도 실패에서 성공까지

> **2026-12-14 09:39 SKT IMS 등록 성공.** 빌드 `0.4.0-alpha75-kr3`, IPsec 없이
> AKA 인증만으로 등록됐습니다. 아래 "실기 결과" 참고. 이 문서의 앞부분은 그 전의
> 실패 분석입니다.

> **2026-12-14 재검토로 정정.** 이 문서에 적힌 관측값은 그대로 유효하지만, 해석 두
> 가지는 철회합니다. "우리 쪽 ESP는 규격대로 만들어지고 있으니 원인은 상대편"이라는
> 판단과, INVITE에 고칠 것이 없다는 판단입니다. 순정 설정·기준 스택과 대조하니 보호된
> 요청의 Via 포트, 전송 방식, INVITE 헤더에서 차이가 나왔습니다.
> [12-재검토-놓친-지점.md](12-재검토-놓친-지점.md)을 먼저 보세요.

SKT 유심(450-05)을 꽂은 V50에서 2026-12-11 저녁에 일어난 등록 시도를 2026-12-14에
기기의 trace와 캡처로 확인했습니다. 설치된 빌드는 `0.4.0-alpha75-kr1 (86)`입니다.

캡처 파일에는 전화번호, IMSI, P-CSCF 주소가 그대로 들어 있어 저장소에 넣지 않았습니다.

## 요약

| 항목 | 결과 |
|---|---|
| IMS 등록 | **실패.** 등록된 적 없음 |
| 실패 지점 | 첫 REGISTER에 대한 401 응답을 이 스택이 거부 |
| 통화 | IMS가 아니라 3G로 내려가서 걸림 (CSFB) |
| 통화 무음 | 원인 미확인. 이 스택이 관여하지 않는 경로 |
| 문자 | 기존 경로로 수신. IMS 문자는 SKT에서 꺼져 있었음 |

## 확인된 것

### 1. SKT P-CSCF까지는 도달했고 정상적인 인증 요구를 받았다

IMS APN이 올라왔을 때 망이 P-CSCF 주소 3개를 내려줬고(IPv4), 세 곳 모두 TCP로
REGISTER를 받아 `401 Unauthorized`와 AKA 인증 요구(`AKAv1-MD5`)를 돌려줬습니다.

- User-Agent `joan-ims/…`은 이 단계에서 거절되지 않았습니다.
- 유심의 ISIM에서 IMPI·IMPU·도메인(`sktims.net`)을 정상적으로 읽었습니다.

### 2. 401 응답에 `Security-Server`가 없다 — 실패의 직접 원인

스택은 `Security-Client`로 IPsec 조합 4개(SHA-1/MD5 × AES/null)를 제안했는데, SKT의
401 응답에는 `WWW-Authenticate`만 있고 `Security-Server` 헤더가 없습니다.

스택은 이 경우를 실패로 처리합니다.

```
reg1=401 FAIL: 401 missing challenge/sec-server
```

(`JoanAppRegister.java`: `p1.wwwAuth == null || p1.secServer == null`이면 중단)

세 P-CSCF에서 모두 같은 결과였고, 12-11 19:04, 19:08, 19:46 세 차례 반복됐습니다.

이것이 뜻하는 바는 둘 중 하나이고, **지금 자료로는 구분할 수 없습니다.**

- SKT가 IPsec 없이 AKA 인증만으로 등록을 받는다.
- SKT가 3DES만 지원하고, 맞는 조합이 없으면 `Security-Server`를 생략한다.

구분하는 방법은 IPsec 없이 두 번째 REGISTER(AKA 응답 포함)를 보내 보는 것입니다.
`200 OK`가 오면 전자이고, 거절되면 후자일 가능성이 커집니다.

### 3. IMS용 데이터 연결이 엉뚱한 APN으로 잡힌다

IMS 연결 요청이 `SKT IMS` APN으로 갈 때도 있지만, 대부분은 `SKT 3G Roaming`
(`roaming.sktelecom.com`) APN으로 잡혔습니다. 이 APN에서는 P-CSCF 주소가 내려오지 않아
등록을 시도조차 못 합니다.

```
waiting: no usable P-CSCF/local pair (… pcscf4=0 pcscf6=0 pcscf_names=2)
```

원인은 ROM의 APN 목록입니다. `SKT 3G Roaming`과 `SKT LTE Roaming`의 유형(type)이
비어 있는데, 안드로이드는 빈 유형을 "모든 유형"으로 취급하므로 IMS 요청까지 이 APN이
받아 버립니다.

| APN | 유형 | 문제 |
|---|---|---|
| SKT IMS (`IMS`) | ims | 정상 |
| SKT LTE INTERNET | default,mms,supl,fota,cbs | 정상 |
| SKT 3G Roaming | (비어 있음) | IMS 요청을 가로챔 |
| SKT LTE Roaming | (비어 있음) | 같은 위험 |

2026-12-14 현재 기기는 이 상태(로밍 APN, P-CSCF 없음)로 대기 중입니다.

ISIM에 P-CSCF 이름이 2개 들어 있지만 주소로 풀리지 않았습니다. 로밍 APN의 DNS로는 IMS
도메인을 찾을 수 없기 때문으로 보입니다(추정).

### 4. 통화와 문자

- 12-11 19:04와 19:45 무렵 데이터 연결의 무선 방식이 LTE에서 3G(UMTS/HSPA)로
  내려갔다가 돌아온 기록이 있습니다. IMS 미등록 상태에서 건 전화가 3G로 내려간
  것(CSFB)과 맞습니다. trace의 `last_dial`도 비어 있어 이 스택은 통화에 관여하지
  않았습니다.
- **무음의 원인은 확인하지 못했습니다.** 통화 기록이 12-11 것이고 기기 로그는 12-14
  부팅 이후만 남아 있어 통화 당시 로그가 없습니다. 3G 통화의 음성은 모뎀과 ROM의
  오디오 HAL이 처리하므로 이 스택 밖의 문제입니다. 로그를 받으면서 통화를 다시 걸어
  봐야 합니다.
- 문자는 IMS 문자가 꺼진 상태(`sms impl ready enabled=false`)에서 받았으므로 기존
  경로로 온 것이 맞습니다.

### 5. 그 밖에

- 망은 LTE에서 VoPS(IMS 음성)를 지원한다고 알립니다(`mVopsSupport=2`).
- IMS APN은 IPv4 주소만 받았습니다.
- 등록 실패 후 IMS 연결이 망 쪽에서 끊긴 기록이 있습니다(`cause=2153`). 의미는
  확인하지 않았습니다.

## IPsec 없는 등록 경로 (2026-12-14 구현)

401에 `Security-Server`가 없으면 중단하지 않고, AKA 응답만으로 두 번째 REGISTER를
보내도록 했습니다. 빌드 `0.4.0-alpha75-kr3` (versionCode 88).

- IPsec SA를 만들지 않고, 두 번째 REGISTER를 P-CSCF의 평문 포트(SKT는 5060)로 보냅니다.
- 등록 이후의 통화·문자 신호도 같은 평문 포트로 갑니다.
- SA 없이 등록한 경우 INVITE에 `Require: sec-agree`를 넣지 않습니다.
- trace의 등록 줄에 `sec=none(plain)`, `ipsec=none`이 찍힙니다.

### 허용 범위

기본으로는 SKT(450-05, 450-11)에서만 허용합니다. 실제로 그렇게 응답하는 것이 관찰된
통신사가 SKT뿐이기 때문입니다(450-11은 같은 망이라는 추정으로 포함). IPsec을 쓰는
망에서 `Security-Server`가 빠진 401은 보안 수준을 낮추려는 공격과 구분되지 않으므로,
모든 통신사에 열어 두지 않았습니다.

다른 통신사에서 시험하려면:

```bash
adb shell settings put global joan_allow_no_ipsec 1
```

SKT에서 막으려면 값을 `0`으로, 기본값으로 되돌리려면 키를 삭제합니다.

### 실기 결과 (2026-12-14)

로밍 APN 두 개의 유형을 `default,supl`로 고치고 kr3를 설치한 뒤 첫 시도에서
등록됐습니다.

```
reg1=401 aka=AKAv1-MD5 qop=none sec_rows=0 sec=none(plain) aka_sync=0
ipsec=none reg2send=…->5060 tpt=tcp … reg2=200 OK
app UA registered public=yes tcp_s=true tcp_c=true granted=600s
```

| 항목 | 결과 |
|---|---|
| IMS 연결 APN | `ims` (APN 수정 후 로밍 APN으로 새지 않음) |
| 첫 REGISTER | 401, `Security-Server` 없음 (이전과 동일) |
| 두 번째 REGISTER | **200 OK**, 평문 TCP, P-CSCF 포트 5060 |
| 등록 유효 시간 | 600초 |
| 프레임워크 | `handleImsRegistered` 기록, MmTel 음성 기능 켜짐 |
| User-Agent | `joan-ims/…` 그대로 통과 |

이로써 확정된 것:

- **SKT는 이 User-Agent에서는 IPsec 없이 등록됩니다.** 3DES 작업과 ROM 재빌드는
  SKT에는 필요 없습니다(순정 형식 User-Agent에서는 AES-CBC로 협상됨).
- User-Agent `joan-ims/…`로도 등록은 됩니다. 다만 이후 시험에서 SKT가 User-Agent에
  따라 다르게 응답한다는 것이 확인됐습니다(아래 "순정 형식 User-Agent 시험").
- 두 번째 REGISTER는 `Require: sec-agree`와 `Security-Client`를 그대로 넣어 보냈고
  SKT가 받아 줬습니다.
- APN 수정 직후 kr1(수정 전 빌드)도 `ims` APN으로 붙어 P-CSCF까지 갔으나 같은
  사유로 실패했습니다. APN 수정과 코드 수정이 둘 다 필요했다는 뜻입니다.

남은 관찰:

- 등록 직후 보낸 등록 상태 구독(reg-event SUBSCRIBE)에 `489`가 왔습니다. SKT가 이
  이벤트 구독을 받지 않는다는 뜻으로 보이며, 등록 자체에는 영향이 없습니다.
- 통화와 문자는 아직 시험하지 않았습니다.
- 등록 갱신(약 8분 주기)이 계속 유지되는지는 시간을 두고 봐야 합니다.

### APN 수정 내용

| APN | 수정 전 유형 | 수정 후 |
|---|---|---|
| SKT 3G Roaming | (비어 있음) | `default,supl` |
| SKT LTE Roaming | (비어 있음) | `default,supl` |

기기의 APN 데이터베이스를 직접 고친 것입니다. 설정 → 네트워크 → APN의 "기본값으로
재설정"을 누르거나 ROM을 새로 올리면 원래대로 돌아가고, 그러면 문제가 재발합니다.
ROM의 APN 목록 자체를 고치는 것이 근본 해결입니다.

## 첫 VoLTE 발신 시도 (2026-12-14 09:43, 09:45)

등록된 상태에서 114로 두 번 걸었고 둘 다 연결되지 않았습니다.

```
dial: shouldProcessCall registered=true -> IMS
app invite reply=100
app invite reply=380 ALTERNATIVE SERVICE
app invite 380 with no usable Contact; not following
dial: start failed: invite refused
```

- 통화는 IMS로 나갔습니다(3G로 내려가지 않음).
- SKT가 INVITE를 받고(100) 약 0.25초 뒤 `380 Alternative Service`로 거절했습니다.
  본문과 Contact가 없어 거절 사유는 응답에 적혀 있지 않습니다.
- 스택이 이 실패를 사유 없이 보고해서 화면이 "거는 중"에 머물렀습니다.

### 우리가 보낸 INVITE에서 의심되는 점

| 항목 | 보낸 값 | 비고 |
|---|---|---|
| 요청 주소 | `tel:114` | 국내 번호인데 `phone-context`가 없음. 규격(RFC 3966, TS 24.229)상 필요 |
| `Supported` | `timer`만 | `100rel`, `precondition` 없음 |
| `P-Preferred-Service` | 없음 | |
| SDP | AMR-WB, AMR, PCMU | 자원 예약(precondition) 속성 없음. EVS 없음 |
| 등록 방식 | IPsec 없음 | 망이 이 때문에 IMS 통화를 거절할 가능성도 배제 못 함 |

어느 것이 원인인지는 380 응답만으로는 알 수 없습니다. 가장 흔하고 고치기 쉬운
번호 형식부터 시험합니다.

### 수정 (빌드 `0.4.0-alpha75-kr4`, versionCode 89)

1. **국내 번호에 `phone-context`를 붙입니다.** 국제 형식(`+`로 시작)이 아닌 번호는
   `tel:114;phone-context=sktims.net` 형태로 보냅니다. MCC 450(국내 3사)에서 기본
   적용이고, 다른 통신사는 기존 형식 그대로입니다.
2. **380을 받으면 플랫폼에 "CS로 다시 걸라"고 알립니다.** 화면이 멈추지 않고 3G로
   다시 걸리게 됩니다.

형식은 설정으로 바꿔 볼 수 있습니다(다음 등록 갱신부터 적용, 재설치 불필요).

```bash
adb shell settings put global joan_dial_format 2
```

| 값 | 형식 |
|---|---|
| 0 | `tel:114` (기존) |
| 1 | `tel:114;phone-context=<홈 도메인>` (국내 기본) |
| 2 | `sip:114;phone-context=<홈 도메인>@<홈 도메인>;user=phone` |

호스트 테스트는 통과했고 실기에서는 아직 시험하지 않았습니다. `phone-context`로
해결되지 않으면 위 표의 다음 항목(precondition, 100rel)을 구현해야 하며, 이는
더 큰 작업입니다.

## kr4 재시험 결과 (2026-12-14 10:20)

114로 두 번 더 걸었고 결과는 같았습니다.

- 요청 주소는 `tel:114;phone-context=sktims.net`으로 나갔습니다.
- SKT는 다시 `380 Alternative Service`(본문 없음)로 답했습니다.
  **번호 형식은 원인이 아니었습니다.**
- 플랫폼에 "CS로 다시 걸라"(코드 146)는 전달됐지만 플랫폼이 3G로 다시 걸지
  않았습니다. 로그에 `onCallStartFailed reasonCode=146` 이후 아무 동작이 없고,
  사용자가 끊을 때까지 화면이 "거는 중"에 머물렀습니다.
- 일반 휴대폰 번호로의 발신과 수신 통화는 아직 시험하지 못했습니다.

### "거는 중"에서 멈추는 문제 (kr5에서 수정, 미설치)

스택은 INVITE를 보내기 전에 이미 통화가 "진행 중"이라고 플랫폼에 알립니다. 그 뒤에
오는 시작 실패 보고를 플랫폼이 처리하지 않는 것으로 보입니다(로그로 본 추정이며
플랫폼 소스로 확인하지는 않았습니다). kr5는 실패 보고 뒤에 통화 종료도 함께 알려
화면이 닫히게 합니다. 3G 자동 재발신은 이 수정으로도 되지 않습니다.

### 남은 원인 후보

| 후보 | 근거 | 확인 방법 |
|---|---|---|
| 가입 회선에 VoLTE(HD Voice)가 이 단말로 열려 있지 않음 | 380은 "IMS 말고 다른 경로로 걸라"는 뜻. 국내 통신사는 단말 정보로 VoLTE 허용을 가르는 것으로 알려져 있음(미확인) | SKT 고객센터·T world에서 HD Voice 가입 상태 확인 |
| User-Agent가 순정 형식이 아님 | 등록은 통과했지만 통화 단계에서 걸러질 수 있음 | `joan_user_agent` 설정 후 재시험(재설치 불필요) |
| precondition·100rel 미지원 | 순정 설정에 `offer_res_code=183`, PRACK·UPDATE 사용이 보임 | 수신 통화의 INVITE를 캡처해 SKT가 요구하는 것을 확인 |
| IPsec 없이 등록함 | 망이 보호되지 않은 등록의 통화를 거절할 가능성 | 위 항목들을 배제한 뒤 판단 |
| 114만의 문제 | 짧은 번호만 시험함 | 일반 휴대폰 번호로 발신 |

## 순정 형식 User-Agent 시험 (2026-12-14 10:33)

`joan_user_agent`에 SKT용 순정 형식 문자열을 넣고 다음 등록 갱신을 기다렸습니다.

**User-Agent에 따라 SKT의 응답이 달라졌습니다.**

| User-Agent | 401의 `Security-Server` | 결과 |
|---|---|---|
| `joan-ims/…` | 없음 | IPsec 없이 등록됨. 통화는 380으로 거절 |
| `TTA-VoLTE/2.0 LM-V500N/…` | **있음**: `hmac-sha-1-96` + `aes-cbc`, 포트 5061/5062 | IPsec SA 생성 성공, 두 번째 REGISTER에 **응답 없음** |

확정된 것:

- **SKT는 User-Agent로 단말을 구분합니다.** 순정 형식이면 정식 VoLTE 단말로 보고
  IPsec을 협상합니다. 앞서 "User-Agent를 바꿀 필요가 없다"고 적은 것은 틀렸습니다.
- **SKT는 AES-CBC를 받아 줍니다. 3DES는 필요 없습니다.** 우리가 제안한 네 조합 중
  `hmac-sha-1-96`/`aes-cbc`를 골랐습니다. ROM 재빌드는 필요하지 않습니다.
- 통화가 380으로 거절된 것은 SKT가 우리를 정식 VoLTE 단말로 취급하지 않았기 때문일
  가능성이 높아졌습니다(추정).

풀어야 할 것:

- IPsec으로 보낸 두 번째 REGISTER에 응답이 전혀 없습니다. TCP는 연결 시간 초과,
  UDP는 5번 보내고 수신 0건. P-CSCF 3곳 모두 같았습니다.
- SA 4개 생성과 소켓 적용은 모두 성공으로 기록됐습니다(`apply_out=ok in=ok`).
- 커널 IPsec 오류 카운터(`/proc/net/xfrm_stat`)는 전부 0입니다. 복호화에 실패한
  수신 패킷도 없다는 뜻이므로, P-CSCF가 답을 보내지 않았거나 우리 패킷이 P-CSCF에
  닿지 않은 것입니다.
- 401의 Via에 `received`가 없어 중간 주소 변환(NAT)의 흔적은 없습니다.
- 원인 후보: ESP 키 유도 불일치, IPv4 ESP가 모뎀 데이터 경로에서 빠지지 않음,
  포트·SPI 사용 방식 차이. 루트가 없어 패킷을 직접 볼 수 없어 아직 가리지 못했습니다.

현재 기기 상태: 이 User-Agent 설정이 남아 있어 **IMS 미등록**이고 180초마다 재시도
중입니다. 통화는 3G로 갑니다. 이전 상태로 되돌리려면:

```bash
adb shell settings delete global joan_user_agent
```

## IPsec 등록 무응답 조사 (2026-12-14 10:44)

재시도 한 번 동안 IMS 인터페이스(`rmnet_data0`)의 패킷 수를 0.3초 간격으로 기록해
등록 trace와 대조했습니다.

| 구간 | 송신 | 수신 |
|---|---|---|
| 첫 REGISTER와 401 (평문 TCP) | 7개 | 5개 |
| 보호된 TCP 연결 시도 | 104바이트 패킷 3개 | **0개** |
| 보호된 UDP REGISTER 5회 | 회당 2개(합 1868바이트) | **0개** |

확인된 것:

- **기기는 ESP 패킷을 실제로 내보냅니다.** 104바이트는 AES-CBC와 HMAC-SHA1-96을
  적용한 TCP SYN의 크기와 일치합니다.
- **돌아오는 패킷이 하나도 없습니다.** 복호화 실패가 아니라 인터페이스 수준에서
  수신이 0입니다. 커널 IPsec 오류 카운터와 IP 오류 카운터도 변화가 없습니다.
- 커널에 설치된 SA는 정상입니다: `hmac(sha1)` 20바이트 키(끝 4바이트 0), 96비트,
  `cbc(aes)` 16바이트 키, 전송 모드. 이 조합은 원본 저장소가 T-Mobile에서 검증한
  것과 같습니다.
- **보호된 REGISTER는 1768바이트라 UDP로 보낼 때 IP 조각 2개로 나뉩니다.** MTU는
  1500입니다.

가설: SKT는 보호 포트에서 TCP를 받지 않고(순정 설정이 4096바이트까지 UDP를 쓰도록
되어 있음), 조각난 UDP 패킷은 망에서 버려진다. 순정 단말은 IPsec 조합을 한 줄만
제안해 REGISTER가 MTU 안에 들어가지만, 이 스택은 네 줄(줄당 약 145바이트)을 제안해
넘친다.

이 가설은 아직 검증되지 않았습니다. 망 쪽에서 무슨 일이 일어나는지는 기기에서 볼 수
없습니다.

### 시험용 설정 (빌드 `0.4.0-alpha75-kr6`, versionCode 91, 미설치)

제안을 SKT가 고른 한 줄(`hmac-sha-1-96` + `aes-cbc`)로 줄이는 설정을 추가했습니다.

```bash
adb shell settings put global joan_ipsec_offer 65538
```

이렇게 하면 보호된 REGISTER가 약 1340바이트가 되어 ESP를 씌워도 한 패킷에
들어갑니다. 비트는 통신사 프로파일과 같습니다: 1 md5, 2 sha1, 0x10000 aes-cbc,
0x20000 null.

kr6에는 kr5의 수정(발신 실패 시 화면이 닫히게 함)도 들어 있습니다.

### kr6 시험 결과 (2026-12-14 11:25, 11:30)

| 제안 | SKT가 고른 조합 | 보호된 REGISTER | 결과 |
|---|---|---|---|
| `0x10002` (sha1 + aes-cbc) | sha1 / aes-cbc | 1298바이트, UDP 한 패킷 | 5회 전송, 수신 0 |
| `0x20002` (sha1 + null) | sha1 / null | 1330바이트 | TCP 시간 초과, UDP 5회 전송, 수신 0 |

- **조각화 가설은 틀렸습니다.** 한 패킷에 들어가도 응답이 없습니다.
- **AES 키 문제도 아닙니다.** 암호화 없음(null)으로도 응답이 없습니다.
- SKT는 우리가 제안한 것을 그대로 골라 줍니다. aes만 제안하면 aes, null만 제안하면
  null입니다. 협상 단계에서는 무엇이든 수락하는 것으로 보입니다.

원본 문서 확인: 순정 설정 `ipsec_spi_3gpp`는 SPI 숫자의 자릿수 표기 방식일 뿐이고
SA 구성과 무관합니다. SPI·포트 범위는 이미 순정과 같은 방식입니다.

남은 가설:

1. **SKT P-CSCF가 실제로는 3DES SA만 만든다.** 순정 설정이 3사 모두 3DES만 제안하고,
   SKT가 협상에서 무엇이든 그대로 돌려주는 점이 근거입니다. 이 경우 P-CSCF가 우리
   패킷을 3DES로 복호화하려다 버리게 됩니다. 추정이며 검증되지 않았습니다.
2. 모뎀이나 망이 이 기기의 ESP 패킷을 어느 한 방향에서 통과시키지 않는다.
3. 무결성 키(IK) 쪽 불일치. 같은 코드가 T-Mobile에서 동작하므로 가능성은 낮습니다.

1번을 확인하려면 3DES SA가 필요한데, 안드로이드 프레임워크가 막고 있습니다
([08-3DES-대응-조사.md](08-3DES-대응-조사.md)). ROM을 다시 빌드하기 전에 확인하는
방법: LineageOS 개발자 옵션의 "루팅된 디버깅"을 켜면 `adb root`로 커널에 3DES SA를
직접 넣어 시험할 수 있고, 패킷도 직접 볼 수 있습니다.

시험 후 `joan_ipsec_offer` 설정은 지웠습니다. `joan_user_agent`는 남아 있습니다.

### 루트 권한으로 확인한 것 (2026-12-14 12:16~12:30)

"루팅된 디버깅"을 켜고 커널 SA와 패킷을 직접 봤습니다.

- 송신 SA만 쓰이고 수신 SA 두 개의 패킷 수는 0입니다.
- 캡처한 ESP 패킷의 무결성 값(HMAC-SHA1-96)이 커널 SA의 키로 계산한 값과 일치합니다.
- 복호화하면 협상한 보호 포트에서 P-CSCF의 5061로 가는 TCP 연결 요청(SYN)이 나옵니다.
- ESP 처리는 ARM 암호화 확장 드라이버가 맡습니다. Qualcomm 하드웨어 암호 엔진이
  아닙니다.
- P-CSCF에서 오는 패킷은 ESP든 평문이든 ICMP든 하나도 없습니다.

**우리 쪽 ESP는 규격대로 만들어지고 있습니다.** 원인은 P-CSCF가 이 SA를 받아들이지
않거나, 패킷이 중간에서 사라지는 쪽입니다. 다음 실험은
[11-3DES-실험.md](11-3DES-실험.md)입니다.

## 이후 경과 (2026-12-14 오후)

- kr8(번호를 `tel:+82…`로, INVITE에 `100rel` 표시)로 114와 일반 휴대폰 번호를 걸었고
  둘 다 같은 380이었습니다. 번호 형식과 `100rel`은 원인이 아닙니다.
- `TTA-VoLTE/3.0 … OMD` 형식의 User-Agent도 `TTA-VoLTE/2.0 …`과 같았습니다. SKT가
  IPsec을 제안하고, 보호된 REGISTER에는 응답이 없었습니다.
- 3DES로 바꿔 보낸 실험도 무응답이었습니다([11](11-3DES-실험.md)).

## 다음 작업

[12-재검토-놓친-지점.md](12-재검토-놓친-지점.md)의 "시험 순서"를 따릅니다. 요약하면
kr9를 설치하고, 순정 형식 User-Agent로 IPsec 등록을 다시 시도한 뒤, 안 되면 IPsec
제안 없이 TTA 단말로 등록해 발신을 시험합니다.

그 뒤에 남는 일:

1. 수신 통화 시험, 등록 갱신이 유지되는지 확인.
2. 3G 통화 무음이 VoLTE에서는 해소되는지 확인.
3. KT·LGU+에서 같은 방식이 통하는지 확인. IPsec 없는 등록은 기본으로 SKT에만
   허용되어 있어 `joan_allow_no_ipsec` 설정이 필요합니다.
4. 문자: SKT는 IMS 문자를 쓰지 않는 것으로 보이므로([12](12-재검토-놓친-지점.md)),
   `joan_sms_over_ims` 시험은 KT·LGU+에서 합니다.

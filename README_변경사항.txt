두당 포털 v125 변경사항 · 2026-12-19 KST

[변경 파일]
- manifest.json (이 README는 올리지 않는다)

[바뀐 내용]
- launch_handler를 넣었다: {"client_mode": "navigate-existing"}.
- 두당을 앱으로 설치한 PC(크롬·엣지)에서 어디고 「두당 열기」를 누르면 두당 앱 창으로 열린다.
- 사용자는 두당 앱 설정에서 「지원되는 링크 열기」를 켜야 한다.
- 안드로이드는 기기마다 다르다. 아이폰은 언제나 사파리로 열린다.

[주의]
- v124 폴더의 manifest.json은 scope "/" 였고 id가 없었다.
- 사이트에 올라간 파일은 scope "/dudang/", id "/dudang/" 였다.
- v125는 사이트에 올라간 파일을 기준으로 만들었다.

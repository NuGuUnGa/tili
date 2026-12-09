# tili (틸리)

스마트폰과 태블릿을 나만의 무선 데스크톱 컨트롤러로 바꾸는 커스터마이징 플랫폼.

현재 [공통 Swift 패키지](packages/SharedSwift)와 [QR v1 JSON Schema](shared/protocol/pairing-v1.schema.json)가 있다. macOS Agent와 iOS/iPadOS 앱은 구현 전이다.

## 패키지 빌드 및 테스트

Swift 6.0 이상을 제공하는 Xcode를 선택한 Mac에서 저장소 루트 기준으로 실행한다.

```sh
xcrun swift build --package-path packages/SharedSwift
xcrun swift test --package-path packages/SharedSwift
```

시뮬레이터를 포함한 검증 절차와 v0.1 명세는 [workspace의 개발 문서](https://github.com/NuGuUnGa/workspace/blob/main/docs/DEVELOPMENT.md)에서 확인한다. 작업 전 [공식 개발 지침](https://github.com/NuGuUnGa/workspace/blob/main/AGENTS.md)을 읽는다.

라이선스는 미정이다.

# AGENTS.md

- [NuGuUnGa/tili](https://github.com/NuGuUnGa/tili)는 tili의 공식 개발 저장소다.
- 작업 시작 전 두 저장소를 안전하게 동기화하고 [workspace의 최신 AGENTS.md][workspace], 관련 명세, [조직 기여 가이드][contributing] 및 [GitHub 공통 설정 가이드][github-setup]를 읽는다. workspace 접근 실패 시 원인과 영향을 확인하고 최신 기획이 필요한 주요 변경은 보류한다.
- 모든 변경은 Issue → Branch → 구현 → Test → Commit → Push → PR → CI → Review → Merge 순서로 진행한다. Issue 번호를 작업 브랜치에 포함하고 Conventional Commits를 사용한다.
- `main`에 직접 푸시하지 않는다. 관련 Issue를 PR에 연결하고 CI·리뷰를 마친 뒤 사용자 승인 후 Squash Merge한다.
- 코드와 문서는 별도의 저장소에서 커밋한다. 코드 PR과 workspace 문서 PR을 서로 연결한다. workspace에 진행 및 검증 결과를 기록하고 코드가 `main`에 병합된 후 구현 완료 상태를 반영한다.

[workspace]: https://github.com/NuGuUnGa/workspace/blob/main/AGENTS.md
[contributing]: https://github.com/NuGuUnGa/.github/blob/main/CONTRIBUTING.md
[github-setup]: https://github.com/NuGuUnGa/.github/blob/main/docs/github-setup.md

# @justfixit/shared-types

TypeScript interface contracts shared across all justfixit.AI packages. This is the single source of truth for all cross-module type definitions.

## Usage

```typescript
import { SystemState, JfxPackage, DiagnosisResult } from '@justfixit/shared-types';
```

## Key Types

| Type | Description |
|------|-------------|
| `SystemState` | Structured system information sent by local agents |
| `DiagnosisResult` | Problems identified by the diagnostic router |
| `JfxPackage` | Complete JFX fix package definition |
| `FixRecommendation` | Fix suggestion with confidence and risk scores |
| `ExecutionResult` | Outcome of executing a JFX fix |
| `OutcomeReport` | Anonymized outcome data for adaptive learning |
| `SearchQuery` / `SearchResult` | Repository search request/response |
| `RiskAssessment` | Risk score with execution path recommendation |
| `PackageScore` | Community scoring with trust tier |
| `ApiUser` | Authenticated user with role and subscription tier |

## Design Principles

- All types are defined here, not in individual packages
- Changes to shared types require coordination across modules
- Types follow the architecture spec exactly
- No runtime dependencies — types only

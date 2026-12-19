# {{ .Title }}

**Status:** {{ .Status }} | **Severity:** {{ .Severity }} | **Duration:** {{ .Duration }}
**Cluster:** {{ .Cluster }} | **Namespace:** {{ .Namespace }}

## Summary
{{ .Summary }}

## Impact
{{ .Impact }}

## Timeline
{{ range .Timeline }}- {{ .Time }}: {{ .Text }}
{{ end }}
## Root cause
{{ .RootCause.Cause }} (confidence: {{ .RootCause.Confidence }})

## Actions taken
{{ .ActionsTaken }}

## Follow-ups
{{ range .FollowUps }}- [ ] {{ . }}
{{ end }}

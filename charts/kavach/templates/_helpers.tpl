{{/* Names */}}
{{- define "kavach.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "kavach.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{- define "kavach.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "kavach.selectorLabels" -}}
app.kubernetes.io/name: {{ include "kavach.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "kavach.labels" -}}
helm.sh/chart: {{ include "kavach.chart" . }}
{{ include "kavach.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: kavach
{{- end }}

{{- define "kavach.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "kavach.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{- define "kavach.leaseName" -}}
{{- default (include "kavach.fullname" .) .Values.leaderElection.leaseName }}
{{- end }}

{{- define "kavach.sharded" -}}
{{- if gt (int .Values.sharding.shards) 1 }}true{{- end }}
{{- end }}

{{/* One pod per replica gets its own /data: more than one replica of a Deployment cannot share a RWO volume,
and the agent's heartbeat file must never be shared between two processes. */}}
{{- define "kavach.dataOnPvc" -}}
{{- if and .Values.persistence.enabled (not (include "kavach.sharded" .)) (eq (int .Values.replicaCount) 1) }}true{{- end }}
{{- end }}

{{/* Fail early on combinations that would run two acting agents or lose the shard identity. */}}
{{- define "kavach.validate" -}}
{{- $replicas := int .Values.replicaCount }}
{{- $shards := int .Values.sharding.shards }}
{{- if and (gt $replicas 1) (not .Values.leaderElection.enabled) }}
{{- fail "replicaCount > 1 needs leaderElection.enabled=true: two active agents would plan the same fix twice" }}
{{- end }}
{{- if and (gt $shards 1) (gt $replicas 1) }}
{{- fail "sharding.shards > 1 runs one pod per shard: keep replicaCount at 1" }}
{{- end }}
{{- if and (gt $shards 1) .Values.leaderElection.enabled }}
{{- fail "sharding.shards > 1 and leaderElection.enabled are exclusive: each shard is one pod" }}
{{- end }}
{{- if and .Values.persistence.existingClaim (or (gt $replicas 1) (gt $shards 1)) }}
{{- fail "persistence.existingClaim works with one replica only (shards get their own volumes)" }}
{{- end }}
{{- if and .Values.oidc.enabled (or (not .Values.oidc.issuerUrl) (not .Values.oidc.clientId) (not .Values.oidc.existingSecret)) }}
{{- fail "oidc.enabled needs oidc.issuerUrl, oidc.clientId and oidc.existingSecret" }}
{{- end }}
{{- if and .Values.ingress.enabled (not .Values.console.enabled) }}
{{- fail "ingress.enabled needs console.enabled: the Ingress points at the console port" }}
{{- end }}
{{- end }}

{{/* The settings file: .Values.config plus mode, with the release namespace always protected. */}}
{{- define "kavach.configJson" -}}
{{- $cfg := deepCopy .Values.config }}
{{- $_ := set $cfg "mode" .Values.mode }}
{{- /* Without an SIE key, sie=serverless stops the agent at start-up (build_sie raises): use the offline stand-ins. */}}
{{- if and (eq (toString (default "" $cfg.sie)) "serverless") (not .Values.sie.existingSecret) }}
{{- $_ := set $cfg "sie" "local" }}
{{- end }}
{{- $protected := list }}
{{- range (default (list) $cfg.protected_namespaces) }}
{{- $protected = append $protected . }}
{{- end }}
{{- if not (has .Release.Namespace $protected) }}
{{- $protected = append $protected .Release.Namespace }}
{{- end }}
{{- $_ := set $cfg "protected_namespaces" $protected }}
{{- toPrettyJson $cfg }}
{{- end }}

{{- define "kavach.heartbeatProbe" -}}
exec:
  command:
    - python
    - -c
    - "import os,time,sys; p='/data/heartbeat'; sys.exit(0 if os.path.exists(p) and time.time()-os.path.getmtime(p) < {{ int .Values.probes.heartbeatMaxAgeSeconds }} else 1)"
{{- end }}

{{/* The pod template shared by the Deployment and the StatefulSet. */}}
{{- define "kavach.podTemplate" -}}
metadata:
  labels:
    {{- include "kavach.selectorLabels" . | nindent 4 }}
    {{- with .Values.podLabels }}
    {{- toYaml . | nindent 4 }}
    {{- end }}
  annotations:
    checksum/config: {{ include "kavach.configJson" . | sha256sum }}
    {{- with .Values.podAnnotations }}
    {{- toYaml . | nindent 4 }}
    {{- end }}
spec:
  serviceAccountName: {{ include "kavach.serviceAccountName" . }}
  {{- with .Values.imagePullSecrets }}
  imagePullSecrets:
    {{- toYaml . | nindent 4 }}
  {{- end }}
  {{- with .Values.priorityClassName }}
  priorityClassName: {{ . }}
  {{- end }}
  securityContext:
    runAsNonRoot: true
    runAsUser: 10001
    fsGroup: 10001
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: kavach
      image: "{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}"
      imagePullPolicy: {{ .Values.image.pullPolicy }}
      # the chart's settings file replaces the one baked into the image (/app/deploy/config.json)
      command: ["python", "-m", "kavach", "--config", "/etc/kavach/config.json"]
      args:
        - live
        - --in-cluster
        - --ticks
        - "0"
        - --mode
        - {{ .Values.mode | quote }}
        - --namespaces
        - {{ join "," .Values.watchNamespaces | quote }}
      {{- if or .Values.metrics.enabled .Values.console.enabled }}
      ports:
        {{- if .Values.metrics.enabled }}
        - name: metrics
          containerPort: {{ int .Values.metrics.port }}
          protocol: TCP
        {{- end }}
        {{- if .Values.console.enabled }}
        - name: console
          containerPort: {{ int .Values.console.port }}
          protocol: TCP
        {{- end }}
      {{- end }}
      env:
        - name: KAVACH_DATA
          value: /data
        - name: POD_NAME
          valueFrom:
            fieldRef:
              fieldPath: metadata.name
        - name: POD_NAMESPACE
          valueFrom:
            fieldRef:
              fieldPath: metadata.namespace
        {{- if .Values.metrics.enabled }}
        - name: KAVACH_METRICS_PORT
          value: {{ .Values.metrics.port | quote }}
        - name: KAVACH_METRICS_ADDR
          value: "0.0.0.0"
        {{- end }}
        {{- if .Values.console.enabled }}
        - name: KAVACH_CONSOLE_PORT
          value: {{ .Values.console.port | quote }}
        {{- end }}
        {{- if .Values.tracing.endpoint }}
        - name: OTEL_EXPORTER_OTLP_ENDPOINT
          value: {{ .Values.tracing.endpoint | quote }}
        - name: OTEL_SERVICE_NAME
          value: {{ .Values.tracing.serviceName | quote }}
        {{- end }}
        {{- if .Values.leaderElection.enabled }}
        - name: KAVACH_LEADER_ELECTION
          value: "true"
        - name: KAVACH_LEASE_NAME
          value: {{ include "kavach.leaseName" . | quote }}
        - name: KAVACH_LEASE_NAMESPACE
          valueFrom:
            fieldRef:
              fieldPath: metadata.namespace
        - name: KAVACH_LEASE_DURATION_S
          value: {{ .Values.leaderElection.leaseDurationSeconds | quote }}
        - name: KAVACH_LEASE_RENEW_DEADLINE_S
          value: {{ .Values.leaderElection.renewDeadlineSeconds | quote }}
        - name: KAVACH_LEASE_RETRY_PERIOD_S
          value: {{ .Values.leaderElection.retryPeriodSeconds | quote }}
        {{- end }}
        {{- if include "kavach.sharded" . }}
        - name: KAVACH_SHARDS
          value: {{ .Values.sharding.shards | quote }}
        - name: KAVACH_SHARD_INDEX
          valueFrom:
            fieldRef:
              fieldPath: metadata.labels['apps.kubernetes.io/pod-index']
        {{- end }}
        {{- if .Values.sie.existingSecret }}
        - name: SIE_API_KEY
          valueFrom:
            secretKeyRef:
              name: {{ .Values.sie.existingSecret | quote }}
              key: {{ .Values.sie.secretKey | quote }}
        {{- end }}
        {{- if .Values.postgres.existingSecret }}
        - name: KAVACH_POSTGRES_DSN
          valueFrom:
            secretKeyRef:
              name: {{ .Values.postgres.existingSecret | quote }}
              key: {{ .Values.postgres.secretKey | quote }}
        {{- end }}
        {{- if .Values.oidc.enabled }}
        - name: KAVACH_OIDC_ISSUER_URL
          value: {{ .Values.oidc.issuerUrl | quote }}
        - name: KAVACH_OIDC_CLIENT_ID
          value: {{ .Values.oidc.clientId | quote }}
        - name: KAVACH_OIDC_CLIENT_SECRET
          valueFrom:
            secretKeyRef:
              name: {{ .Values.oidc.existingSecret | quote }}
              key: {{ .Values.oidc.clientSecretKey | quote }}
        - name: KAVACH_OIDC_REDIRECT_URL
          value: {{ .Values.oidc.redirectUrl | quote }}
        - name: KAVACH_OIDC_SCOPES
          value: {{ join " " .Values.oidc.scopes | quote }}
        - name: KAVACH_OIDC_ROLE_CLAIM
          value: {{ .Values.oidc.roleClaim | quote }}
        {{- end }}
        {{- with .Values.extraEnv }}
        {{- toYaml . | nindent 8 }}
        {{- end }}
      resources:
        {{- toYaml .Values.resources | nindent 8 }}
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        runAsNonRoot: true
        capabilities:
          drop: ["ALL"]
      volumeMounts:
        - name: data
          mountPath: /data
        - name: tmp
          mountPath: /tmp
        - name: config
          mountPath: /etc/kavach
          readOnly: true
      # The agent removes the old heartbeat when it starts and writes it after start-up, after each red-team
      # run and after each tick. The startup probe allows a slow start; after it the liveness probe restarts a
      # loop that made no progress.
      startupProbe:
        {{- include "kavach.heartbeatProbe" . | nindent 8 }}
        periodSeconds: {{ int .Values.probes.startup.periodSeconds }}
        failureThreshold: {{ int .Values.probes.startup.failureThreshold }}
      livenessProbe:
        {{- include "kavach.heartbeatProbe" . | nindent 8 }}
        periodSeconds: {{ int .Values.probes.liveness.periodSeconds }}
        failureThreshold: {{ int .Values.probes.liveness.failureThreshold }}
  volumes:
    - name: tmp
      emptyDir: {}
    - name: config
      configMap:
        name: {{ include "kavach.fullname" . }}-config
    {{- if include "kavach.dataOnPvc" . }}
    - name: data
      persistentVolumeClaim:
        claimName: {{ .Values.persistence.existingClaim | default (printf "%s-data" (include "kavach.fullname" .)) }}
    {{- else if not (and (include "kavach.sharded" .) .Values.persistence.enabled) }}
    - name: data
      emptyDir: {}
    {{- end }}
  {{- with .Values.nodeSelector }}
  nodeSelector:
    {{- toYaml . | nindent 4 }}
  {{- end }}
  {{- with .Values.affinity }}
  affinity:
    {{- toYaml . | nindent 4 }}
  {{- end }}
  {{- with .Values.tolerations }}
  tolerations:
    {{- toYaml . | nindent 4 }}
  {{- end }}
{{- end }}

# GKE quickstart

Run the effector read-only against a GKE Standard cluster, with its tokens minted off the bailiff host. Read `MANAGED_CLUSTERS.md` first for what `platform: gke` changes and the cloud IAM check; this page is only the setup order.

Tested twice on 2026-11-30 at 825d593 against 1.36.4-gke.2377000 in europe-west1-b, each time on a new cluster with a Compute Engine VM (Debian 13) as the bailiff host, running as its own service account. The commands in steps 1 to 6 ran as written with the values filled in, except that the cluster was created with one e2-medium node (`--num-nodes 1 --machine-type e2-medium`). The host's service account was created for the run and granted only the `secretAccessor` binding from step 6. The first run's `services enable` list turned Cloud Scheduler on; the other APIs were already on.

In the first run the fetcher ran from a shell loop and the effector ran alone, with no valid released call (one call with a malformed release, sent during the failed checks, was refused with `release_malformed`). It showed the RBAC check passing across five token replacements, failing with `GET /version returned 401` once the installed tokens had expired, and passing again after one more fetch, without a restart.

In the second run the fetcher ran from a systemd timer (a oneshot service as the effector's uid, `OnUnitActiveSec=60`), and the host ran the docket, decide, the custodian, the effector with `--platform gke` and agentgateway v1.7.0, set up by the classes of the live-run harness. A scripted client, with no model, sent one released `list_pods` call every 3 s for 34 minutes through the gateway: 682 calls, 558 answered with the pod list, 123 refused with `effector_rbac_unverified` after a failed RBAC check, and the first refused with `effector_release_predates_start`. The docket it wrote was not verified. What that run showed:

- Released calls were answered on the tokens the fetcher wrote, across six installed tokens, each with a lifetime of 600 s.
- The API server accepted a token for about 65 s after its `exp`. The installed tokens expired twice: once with the timer stopped, and once after the host's read grant was removed (below). Each time 22 released calls sent after the expiry were answered, the last one 63 s after it. In the second expiry a `GET /version` with the installed token every second got 200 until 64.7 s after the expiry and 401 from 65.7 s on. Kubernetes release-1.36 validates `exp` with go-jose's default leeway of one minute (`pkg/serviceaccount/claims.go`; `jwt/validation.go` in go-jose v2.6.3); the rest of the 65 s was not traced.
- Both times an RBAC check happened to run 65.6 s to 65.8 s after the expiry and failed with `GET /version returned 401`, and every released call after it was refused with `effector_rbac_unverified` (first refusal 66 s after the expiry, 666 s after the token was minted). The check runs every 60 s, so in general it can fail up to 60 s after the API server starts rejecting the token. No call was sent between the last answered one and that check, so what a released call returns in that gap was not observed.
- After the timer was started again the next check passed and calls were answered, without a restart.
- The fetcher refused, with exit 1 and nothing written: an existing token file with mode 0644, a directory with mode 0777, a token naming another account, and a secret it could not read.
- Stop, cancelling: an execution started by hand and cancelled ended as `Cancelled by user`.
- Stop, the host's read grant: after the binding was removed, fetches 9 s and 70 s later still succeeded and the second installed new tokens; the fetch 131 s later and every later one failed with `PERMISSION_DENIED`. The token installed 70 s after the removal had been minted 57 s after it, and the API server accepted it until about 12 minutes after the removal.
- Stop, the RoleBinding: after it was deleted, the next two executions (one already started by the schedule, one by hand) failed with `the token request for bailiff-system/effector answered 403`. No secret version was added and the newest one stayed enabled.
- Cloud Run listed 19 executions: 16 succeeded, the two above failed and one was cancelled.

The read-only agent run in `examples/live-run/README.md` (Results on GKE) covers a model as the client and refusal under RBAC drift, with tokens minted by its harness. An earlier run (2026-11-23) used a laptop as the host, signed in as a project owner.

## Shape

```
Cloud Scheduler (every 2 min) --> Cloud Run job "bailiff-minter" --TokenRequest via DNS endpoint--> GKE
                                          |
                                          v
                              Secret Manager "bailiff-tokens" (one enabled version)
                                          |
                    bailiff host: fetch_tokens.py every 60 s --> effector.token, audit.token (0600)
                                          |
                    effector --IP endpoint, cluster CA--> GKE (reads only)
```

- The minter's Google service account can create tokens only for `effector` and `effector-audit` in `bailiff-system`. It cannot read the secret.
- The host can read the secret and nothing else; it cannot mint. Its `secretAccessor` grant is standing, so whoever takes the host's Google identity reads every new token the minter publishes until that grant is revoked (Stop). Each token expires 600 s after it is minted, and on the tested cluster (1.36.4-gke.2377000) the API server accepted it for about 65 s more.
- If the minter or the fetcher stops, the effector refuses released calls with `effector_token_expired` from the installed effector token's `exp`, 600 s after it was minted, by the host's clock (`EFFECTOR.md`). The tested runs predate that rule: in them the effector answered calls until the API server rejected the token, about 665 s after minting. The drift check now applies the rule to its own requests and fails at its first run after `exp`; in the tested runs it failed once the API server rejected its token, and the effector then refused every call with `effector_rbac_unverified`. The rule has not been run against GKE.

## 1. Variables

```sh
PROJECT=<project>
ZONE=<zone>
REGION=<region of the zone>
CLUSTER=<cluster>
MINTER=bailiff-minter@$PROJECT.iam.gserviceaccount.com
TRIGGER=bailiff-scheduler@$PROJECT.iam.gserviceaccount.com
gcloud services enable container.googleapis.com run.googleapis.com cloudscheduler.googleapis.com \
  secretmanager.googleapis.com artifactregistry.googleapis.com cloudbuild.googleapis.com --project $PROJECT
```

## 2. Cluster

The minter reaches the control plane through the DNS endpoint, authenticated by IAM, so it needs no authorized network. For an existing cluster use `gcloud container clusters update $CLUSTER --enable-dns-access`.

```sh
gcloud container clusters create $CLUSTER --zone $ZONE --release-channel regular --enable-dns-access --project $PROJECT
DNS_ENDPOINT=$(gcloud container clusters describe $CLUSTER --zone $ZONE --project $PROJECT \
  --format 'value(controlPlaneEndpointsConfig.dnsEndpointConfig.endpoint)')
```

## 3. Effector RBAC

Generate and apply the effector's RBAC as in `MANAGED_CLUSTERS.md` (Install), with `--namespace bailiff-system --service-account effector`. The applier must not be anonymous, a control-plane, node or `kube-system` identity, or a service account in the webhook namespace; the generated guard policies refuse it.

## 4. Minter identity, secret and RBAC

```sh
gcloud iam service-accounts create bailiff-minter --project $PROJECT
gcloud secrets create bailiff-tokens --replication-policy automatic --project $PROJECT
gcloud projects add-iam-policy-binding $PROJECT --member serviceAccount:$MINTER \
  --role roles/container.clusterViewer --condition None
gcloud secrets add-iam-policy-binding bailiff-tokens --member serviceAccount:$MINTER \
  --role roles/secretmanager.secretVersionManager --project $PROJECT
```

`roles/container.clusterViewer` lets the minter authenticate to every cluster in the project but grants no Kubernetes objects; RBAC grants the rest. `roles/secretmanager.secretVersionManager` adds and destroys versions without reading them.

Apply as the cluster admin, replacing `<MINTER>`:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: bailiff-token-minter
  namespace: bailiff-system
rules:
  - apiGroups: [""]
    resources: ["serviceaccounts/token"]
    resourceNames: ["effector", "effector-audit"]
    verbs: ["create"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: bailiff-token-minter
  namespace: bailiff-system
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: bailiff-token-minter
subjects:
  - apiGroup: rbac.authorization.k8s.io
    kind: User
    name: <MINTER>
```

Check: `kubectl auth can-i create serviceaccounts/effector --subresource=token -n bailiff-system --as $MINTER` is `yes`, and the same for `serviceaccounts/default` is `no`.

## 5. Minter job and schedule

Build from the repo root; the image holds only `deploy/gke/mint_tokens.py` on a pinned Python base.

```sh
gcloud artifacts repositories create bailiff --repository-format docker --location $REGION --project $PROJECT
IMAGE=$REGION-docker.pkg.dev/$PROJECT/bailiff/minter:$(git rev-parse --short HEAD)
cat > /tmp/cloudbuild.yaml <<EOF
steps:
- name: gcr.io/cloud-builders/docker
  args: [build, -f, deploy/gke/Dockerfile.minter, -t, $IMAGE, .]
images: [$IMAGE]
EOF
gcloud builds submit . --config /tmp/cloudbuild.yaml --region $REGION --project $PROJECT

gcloud run jobs create bailiff-minter --image $IMAGE --region $REGION --service-account $MINTER \
  --max-retries 0 --task-timeout 120s --project $PROJECT \
  --set-env-vars BAILIFF_CLUSTER_HOST=$DNS_ENDPOINT,BAILIFF_NAMESPACE=bailiff-system,BAILIFF_EFFECTOR_ACCOUNT=effector,BAILIFF_AUDIT_ACCOUNT=effector-audit,BAILIFF_SECRET=projects/$PROJECT/secrets/bailiff-tokens
gcloud run jobs execute bailiff-minter --region $REGION --wait --project $PROJECT

gcloud iam service-accounts create bailiff-scheduler --project $PROJECT
gcloud run jobs add-iam-policy-binding bailiff-minter --region $REGION --member serviceAccount:$TRIGGER \
  --role roles/run.invoker --project $PROJECT
gcloud scheduler jobs create http bailiff-minter --location $REGION --schedule '*/2 * * * *' \
  --uri "https://run.googleapis.com/v2/projects/$PROJECT/locations/$REGION/jobs/bailiff-minter:run" \
  --http-method POST --oauth-service-account-email $TRIGGER --project $PROJECT
```

Each run checks that both tokens name the right account and live at most 600 s (GKE issued exactly 600 s), adds one version, and destroys only versions numbered below its own, so a late run never destroys a newer one. A run that fails before adding its version destroys nothing; one that fails while destroying leaves older versions enabled until the next run. Each socket operation times out after 10 s, and the job's `--task-timeout 120s` bounds the whole run.

The effector uses an installed token for released calls until its `exp`, 600 s after minting; the fetcher refuses to install one with under 60 s left. The tested API server accepted a token about 65 s longer, which the effector does not use. At every 2 minutes, three runs in a row can fail and the effector keeps working if the fourth publishes within about 60 s of its schedule tick; a slower fourth run (up to the 120 s task timeout) can leave a gap. At every 5 minutes, one failed run stops the effector. Alert on the job's failed executions and on the age of the installed tokens (for example, over 360 s); the fetcher also exits non-zero once the newest published token has under 60 s left.

The fetcher never replaces an installed token with one issued earlier, so a run that minted first but published last cannot shorten the effector's tokens.

## 6. Host

Grant the host's Google identity read access to the one secret:

```sh
gcloud secrets add-iam-policy-binding bailiff-tokens --member <host principal> \
  --role roles/secretmanager.secretAccessor --project $PROJECT
```

As the effector's uid, every 60 s, never two at once (a systemd timer does not overlap runs; with cron, wrap the command in `flock -n`), into a directory owned by that uid and not writable by group or others:

```sh
python deploy/gke/fetch_tokens.py --project $PROJECT --secret bailiff-tokens \
  --namespace bailiff-system --effector-account effector --audit-account effector-audit \
  --effector-token /var/lib/bailiff-effector/effector.token --audit-token /var/lib/bailiff-effector/audit.token
```

It refuses a secret unless each token names its own service account, lives at most 600 s, was not issued in the future and has at least 60 s left. It refuses an existing token file that is not 0600 and a directory others can write, and replaces a file only when its token changed. Then initialize and run the effector with `--platform gke`, the IP endpoint and the cluster CA (`MANAGED_CLUSTERS.md`, Endpoint and CA), and those two files.

## Stop

- Stop minting: pause the schedule, then cancel executions until `executions list` shows none running. The effector refuses released calls once the installed effector token's `exp` has passed, 600 s after it was minted. In the tested runs, which predate that rule, no call was answered later than about 665 s after the last published tokens were minted: their 600 s lifetime plus the API server's expiry leeway.

  ```sh
  gcloud scheduler jobs pause bailiff-minter --location $REGION --project $PROJECT
  gcloud run jobs executions list --job bailiff-minter --region $REGION --project $PROJECT
  gcloud run jobs executions cancel <execution> --region $REGION --project $PROJECT
  ```

- Host lost or suspected: remove its read grant, then stop minting as above. IAM changes are not immediate: in the tested run the host could still read the secret 70 s after the removal and could not 131 s after it. Whoever holds a token already read can use it against the API server directly, for about 665 s after its minting on the tested cluster; the effector's checks play no part in that. In the tested run the last token read stayed usable until about 12 minutes after the removal. For a faster stop see `MANAGED_CLUSTERS.md` (Stop).

  ```sh
  gcloud secrets remove-iam-policy-binding bailiff-tokens --member <host principal> \
    --role roles/secretmanager.secretAccessor --project $PROJECT
  ```

- Cut the minter off: delete the `bailiff-token-minter` RoleBinding.

## Not tested

- A model as the client of an effector that uses the tokens written by `fetch_tokens.py`; the 2026-11-30 run used a scripted client, and the agent run used tokens minted by the live-run harness.
- A released call that reaches the API server after it rejects the token and before the effector's next RBAC check fails.
- The fetcher under cron with `flock`, two fetches at once, and its refusals for a token issued in the future, living over 600 s or with under 60 s left.
- A late minter run, a run that fails while destroying versions, and the alerts step 5 recommends.
- The minter on a private cluster or with VPC Service Controls.
- A host outside Google Cloud, or a host principal other than a user account or a Compute Engine service account.

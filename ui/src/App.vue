<script setup lang="ts">
import { computed, defineAsyncComponent, onMounted, onUnmounted, ref, watch } from "vue";
import {
  Activity,
  HardDrive,
  KeyRound,
  ListChecks,
  Lock,
  LogOut,
  Server,
  ShieldCheck,
  Sliders,
  X,
} from "lucide-vue-next";
import {
  BASE_PREFIX,
  apiFetch,
  type AdminOverview,
  type JobDetail,
  type WorkerView,
} from "./api";
import { useClusterQueries, type ClusterTab } from "./composables/useClusterQueries";
import { localDateTimeToUtcIso } from "./utils/format";

const StatusTab = defineAsyncComponent(() => import("./components/StatusTab.vue"));
const WorkersTab = defineAsyncComponent(() => import("./components/WorkersTab.vue"));
const JobsTab = defineAsyncComponent(() => import("./components/JobsTab.vue"));
const StorageTab = defineAsyncComponent(() => import("./components/StorageTab.vue"));
const PolicyTab = defineAsyncComponent(() => import("./components/PolicyTab.vue"));
const TokensTab = defineAsyncComponent(() => import("./components/TokensTab.vue"));
const JobDetailModal = defineAsyncComponent(() => import("./components/JobDetailModal.vue"));

const VALID_TABS: ClusterTab[] = ["status", "workers", "jobs", "storage", "policy", "tokens"];

function parseInitialParams() {
  const qs = new URLSearchParams(window.location.search);
  const qTab = qs.get("tab") as ClusterTab | null;
  const initTab: ClusterTab =
    qTab && VALID_TABS.includes(qTab)
      ? qTab
      : /\/admin\/?$/.test(window.location.pathname)
        ? "workers"
        : "status";
  return {
    tab: initTab,
    status: qs.get("status") || "",
    kind: qs.get("kind") || "",
    tier: qs.get("tier") || "",
    worker: qs.get("worker") || "",
    window: qs.get("window") || "",
    after: qs.get("after") || "",
    before: qs.get("before") || "",
    sort: qs.get("sort") || "created_desc",
    q: qs.get("q") || "",
    page: Math.max(1, Number(qs.get("page") || 1) || 1),
  };
}

const init = parseInitialParams();
const tab = ref<ClusterTab>(init.tab);
const adminToken = ref<string>(sessionStorage.getItem("gb_ci_admin_token") || "");
const tokenInput = ref("");
const authed = computed(() => adminToken.value.length > 0);
const showLoginModal = ref(false);
const loginError = ref("");
const loggingIn = ref(false);
const actionError = ref("");
const copiedKey = ref("");
const nowMs = ref(Date.now());

const jobPage = ref(init.page);
const jobPageSize = ref(15);
const jobSearch = ref(init.q);
const committedJobSearch = ref(init.q);
const jobFilterStatus = ref(init.status);
const jobFilterKind = ref(init.kind);
const jobFilterTier = ref(init.tier);
const jobFilterWorker = ref(init.worker);
const jobFilterWindow = ref(init.window);
const jobFilterAfter = ref(init.after);
const jobFilterBefore = ref(init.before);
const jobSort = ref(init.sort);
const selectedJob = ref<JobDetail | null>(null);

const jobsUrl = computed<string>(() => {
  const qs = new URLSearchParams();
  qs.set("page", String(jobPage.value));
  qs.set("page_size", String(jobPageSize.value));
  if (jobFilterStatus.value) qs.set("status", jobFilterStatus.value);
  if (jobFilterKind.value) qs.set("kind", jobFilterKind.value);
  if (jobFilterTier.value) qs.set("tier", jobFilterTier.value);
  if (jobFilterWorker.value) qs.set("worker_id", jobFilterWorker.value);
  if (jobFilterWindow.value === "custom") {
    const afterIso = localDateTimeToUtcIso(jobFilterAfter.value);
    const beforeIso = localDateTimeToUtcIso(jobFilterBefore.value);
    if (afterIso) qs.set("created_after", afterIso);
    if (beforeIso) qs.set("created_before", beforeIso);
  } else if (jobFilterWindow.value) {
    qs.set("since_hours", jobFilterWindow.value);
  }
  if (jobSort.value && jobSort.value !== "created_desc") {
    qs.set("sort", jobSort.value);
  }
  if (committedJobSearch.value.trim()) qs.set("q", committedJobSearch.value.trim());
  const prefix = authed.value ? "/api/admin/v1/jobs" : "/api/public/v1/jobs";
  return `${prefix}?${qs.toString()}`;
});

function handleAdminAuthExpired() {
  if (!adminToken.value) return;
  adminToken.value = "";
  sessionStorage.removeItem("gb_ci_admin_token");
  selectedJob.value = null;
  clearAdminCache();
  if (tab.value === "tokens" || tab.value === "policy" || tab.value === "storage") {
    tab.value = "status";
  }
  actionError.value = "管理员令牌无效或已过期，已切回公开只读看板。";
}

const {
  pubStatus,
  overview,
  workers,
  jobs,
  jobsTotal,
  jobTotalPages,
  tiers,
  timeoutBoostPolicy,
  maintenanceStatus,
  storageTelemetry,
  workloadAnalytics,
  refreshing,
  queryError,
  refreshActive,
  refreshJobs,
  clearAdminCache,
  setPolicyCache,
  setMaintenanceCache,
} = useClusterQueries({
  tab,
  authed,
  adminToken,
  jobsUrl,
  onAuthError: handleAdminAuthExpired,
});

const errorMsg = computed(() => actionError.value || queryError.value);

const totalJobsRunning = computed(() =>
  (pubStatus.value?.tiers || []).reduce((acc, t) => acc + (t.jobs_running || 0), 0),
);
const totalJobsQueued = computed(() =>
  (pubStatus.value?.tiers || []).reduce((acc, t) => acc + (t.jobs_queued || 0), 0),
);

const workerFilterOptions = computed(() => {
  const ids = new Set<string>();
  for (const w of workers.value) {
    if (w.worker_id) ids.add(w.worker_id);
  }
  if (jobFilterWorker.value) ids.add(jobFilterWorker.value);
  return Array.from(ids).sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
});

let clockTimer: number | null = null;

function syncUrlState() {
  const qs = new URLSearchParams();
  if (tab.value !== "status") qs.set("tab", tab.value);
  if (tab.value === "jobs") {
    if (jobFilterStatus.value) qs.set("status", jobFilterStatus.value);
    if (jobFilterKind.value) qs.set("kind", jobFilterKind.value);
    if (jobFilterTier.value) qs.set("tier", jobFilterTier.value);
    if (jobFilterWorker.value) qs.set("worker", jobFilterWorker.value);
    if (jobFilterWindow.value) qs.set("window", jobFilterWindow.value);
    if (jobFilterWindow.value === "custom") {
      if (jobFilterAfter.value) qs.set("after", jobFilterAfter.value);
      if (jobFilterBefore.value) qs.set("before", jobFilterBefore.value);
    }
    if (jobSort.value && jobSort.value !== "created_desc") qs.set("sort", jobSort.value);
    if (committedJobSearch.value.trim()) qs.set("q", committedJobSearch.value.trim());
    if (jobPage.value > 1) qs.set("page", String(jobPage.value));
  }
  const query = qs.toString();
  const basePath = BASE_PREFIX ? `${BASE_PREFIX}/` : "/";
  const nextUrl = query ? `${basePath}?${query}` : basePath;
  if (window.location.pathname + window.location.search !== nextUrl) {
    window.history.replaceState(null, "", nextUrl);
  }
}

function openLoginModal() {
  loginError.value = "";
  tokenInput.value = "";
  showLoginModal.value = true;
}

function closeLoginModal() {
  showLoginModal.value = false;
  loginError.value = "";
  tokenInput.value = "";
}

async function loginAdmin() {
  const t = tokenInput.value.trim();
  if (!t || loggingIn.value) return;
  loggingIn.value = true;
  loginError.value = "";
  try {
    await apiFetch<AdminOverview>("/api/admin/v1/overview", t);
    adminToken.value = t;
    sessionStorage.setItem("gb_ci_admin_token", t);
    actionError.value = "";
    showLoginModal.value = false;
    tokenInput.value = "";
    await refreshActive();
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    loginError.value =
      msg.includes("HTTP 401") || msg.includes("HTTP 403") ? "CI_ADMIN_TOKEN 无效，请核对后重试。" : msg;
  } finally {
    loggingIn.value = false;
  }
}

function logoutAdmin() {
  adminToken.value = "";
  sessionStorage.removeItem("gb_ci_admin_token");
  actionError.value = "";
  selectedJob.value = null;
  clearAdminCache();
  if (tab.value === "tokens" || tab.value === "policy" || tab.value === "storage") {
    tab.value = "status";
  }
  void refreshActive();
}

async function toggleDrain(w: WorkerView) {
  try {
    actionError.value = "";
    await apiFetch(`/api/admin/v1/workers/${encodeURIComponent(w.worker_id)}/drain`, adminToken.value, {
      method: "POST",
      body: JSON.stringify({ drain: !w.drain_requested }),
    });
    await refreshActive();
  } catch (err: unknown) {
    actionError.value = err instanceof Error ? err.message : String(err);
  }
}

async function deleteWorker(w: WorkerView) {
  try {
    actionError.value = "";
    await apiFetch(`/api/admin/v1/workers/${encodeURIComponent(w.worker_id)}`, adminToken.value, {
      method: "DELETE",
    });
    await refreshActive();
  } catch (err: unknown) {
    actionError.value = err instanceof Error ? err.message : String(err);
  }
}

async function openJob(jobId: string) {
  try {
    actionError.value = "";
    const prefix = authed.value ? "/api/admin/v1/jobs" : "/api/public/v1/jobs";
    selectedJob.value = await apiFetch<JobDetail>(
      `${prefix}/${encodeURIComponent(jobId)}`,
      authed.value ? adminToken.value : undefined,
    );
  } catch (err: unknown) {
    actionError.value = err instanceof Error ? err.message : String(err);
  }
}

async function cancelJob(jobId: string, reason = "") {
  const cleanReason = reason.trim() || "cancelled by admin";
  try {
    actionError.value = "";
    await apiFetch(`/api/admin/v1/jobs/${encodeURIComponent(jobId)}/cancel`, adminToken.value, {
      method: "POST",
      body: JSON.stringify({ reason: cleanReason }),
    });
    await refreshActive();
    if (selectedJob.value?.job_id === jobId) {
      await openJob(jobId);
    }
  } catch (err: unknown) {
    actionError.value = err instanceof Error ? err.message : String(err);
  }
}

async function refreshBaseSnapshot() {
  const res = await apiFetch<{ job_id: string }>("/api/admin/v1/base-snapshot/refresh", adminToken.value, {
    method: "POST",
    body: JSON.stringify({ reason: "manual admin ui" }),
  });
  alert(`已派发底座刷新作业：${res.job_id}`);
  await refreshActive();
}

async function copyText(text: string, key = "generic") {
  await navigator.clipboard.writeText(text);
  copiedKey.value = key;
  window.setTimeout(() => {
    if (copiedKey.value === key) copiedKey.value = "";
  }, 1600);
}

function goPage(next: number) {
  const clamped = Math.max(1, Math.min(jobTotalPages.value, next));
  if (clamped === jobPage.value) return;
  jobPage.value = clamped;
  syncUrlState();
}

function queryJobsResetPage() {
  committedJobSearch.value = jobSearch.value;
  jobPage.value = 1;
  syncUrlState();
  void refreshJobs();
}

function onKeyDown(ev: KeyboardEvent) {
  if (ev.key === "Escape") {
    if (showLoginModal.value) {
      closeLoginModal();
    } else if (selectedJob.value) {
      selectedJob.value = null;
    }
  }
}

watch(tab, () => {
  syncUrlState();
});

watch(jobTotalPages, (tp) => {
  if (jobPage.value > tp) {
    jobPage.value = tp;
  }
});

watch(
  [
    jobFilterStatus,
    jobFilterKind,
    jobFilterTier,
    jobFilterWorker,
    jobFilterWindow,
    jobFilterAfter,
    jobFilterBefore,
    jobSort,
    jobPageSize,
  ],
  () => {
    jobPage.value = 1;
    syncUrlState();
  },
);

onMounted(() => {
  window.addEventListener("keydown", onKeyDown);
  clockTimer = window.setInterval(() => {
    nowMs.value = Date.now();
  }, 1000);
});

onUnmounted(() => {
  window.removeEventListener("keydown", onKeyDown);
  if (clockTimer) clearInterval(clockTimer);
});
</script>

<template>
  <div class="shell">
    <header class="topbar">
      <div class="brand">
        <span class="brand-dot"></span>
        <span>Goldbach CI v4</span>
        <span class="badge b-info">{{ pubStatus?.service_version || "4.5.3" }}</span>
      </div>
      <nav class="tabs">
        <button class="tab" :class="{ active: tab === 'status' }" @click="tab = 'status'">
          <Activity :size="15" />集群状态
        </button>
        <button class="tab" :class="{ active: tab === 'workers' }" @click="tab = 'workers'">
          <Server :size="15" />{{ authed ? "节点管理" : "节点监控" }}
        </button>
        <button class="tab" :class="{ active: tab === 'jobs' }" @click="tab = 'jobs'">
          <ListChecks :size="15" />{{ authed ? "作业与日志" : "作业队列" }}
        </button>
        <button v-if="authed" class="tab" :class="{ active: tab === 'storage' }" @click="tab = 'storage'">
          <HardDrive :size="15" />管理监控
        </button>
        <button v-if="authed" class="tab" :class="{ active: tab === 'policy' }" @click="tab = 'policy'">
          <Sliders :size="15" />策略配置
        </button>
        <button v-if="authed" class="tab" :class="{ active: tab === 'tokens' }" @click="tab = 'tokens'">
          <KeyRound :size="15" />JWT 签发
        </button>
        <span v-if="authed" class="badge b-ok" style="margin-left: 6px; display: inline-flex; align-items: center; gap: 4px">
          <ShieldCheck :size="13" />管理模式
        </span>
        <span v-else class="badge b-muted" style="margin-left: 6px">公开只读</span>
        <button v-if="authed" class="tab" @click="logoutAdmin">
          <LogOut :size="14" />退出管理
        </button>
        <button v-else class="tab" @click="openLoginModal">
          <Lock :size="14" />管理员登录
        </button>
      </nav>
    </header>

    <div v-if="errorMsg" class="error-banner">{{ errorMsg }}</div>

    <div
      v-if="pubStatus?.maintenance?.enabled"
      class="card"
      :style="{
        marginBottom: '14px',
        padding: '10px 14px',
        borderColor: totalJobsRunning === 0 ? 'rgba(16, 185, 129, 0.55)' : 'rgba(245, 158, 11, 0.6)',
        background: totalJobsRunning === 0 ? 'rgba(16, 185, 129, 0.12)' : 'rgba(245, 158, 11, 0.12)',
      }"
    >
      <div class="row-between" style="flex-wrap: wrap; gap: 8px; align-items: center">
        <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap; font-size: 13px">
          <span class="badge" :class="totalJobsRunning === 0 ? 'b-ok' : 'b-warn'">
            {{ totalJobsRunning === 0 ? "维护已排空 · 可安全升级/重启" : "维护排空中 · 已冻结派单与扩缩容" }}
          </span>
          <span>
            当前运行中 <strong class="mono">{{ totalJobsRunning }}</strong> · 排队暂存
            <strong class="mono">{{ totalJobsQueued }}</strong>
            <template v-if="pubStatus.maintenance.reject_new_jobs"> · <strong>已开启拒收新提交 (422)</strong></template>
            <template v-else> · 新提交无损入队暂存</template>
          </span>
          <span v-if="pubStatus.maintenance.reason" style="color: var(--muted)">
            （{{ pubStatus.maintenance.reason }}）
          </span>
        </div>
        <button v-if="authed && tab !== 'policy'" class="btn secondary sm" @click="tab = 'policy'">
          前往维护开关
        </button>
      </div>
    </div>

    <StatusTab v-if="tab === 'status' && pubStatus" :pub-status="pubStatus" :now-ms="nowMs" />

    <WorkersTab
      v-else-if="tab === 'workers'"
      :workers="workers"
      :overview="overview"
      :pub-status="pubStatus"
      :authed="authed"
      :refreshing="refreshing"
      :now-ms="nowMs"
      @refresh="refreshActive"
      @refresh-base="refreshBaseSnapshot"
      @open-job="openJob"
      @toggle-drain="toggleDrain"
      @delete-worker="deleteWorker"
    />

    <JobsTab
      v-else-if="tab === 'jobs'"
      v-model:search="jobSearch"
      v-model:filter-status="jobFilterStatus"
      v-model:filter-kind="jobFilterKind"
      v-model:filter-tier="jobFilterTier"
      v-model:filter-worker="jobFilterWorker"
      v-model:filter-window="jobFilterWindow"
      v-model:filter-after="jobFilterAfter"
      v-model:filter-before="jobFilterBefore"
      v-model:sort="jobSort"
      v-model:page-size="jobPageSize"
      :jobs="jobs"
      :jobs-total="jobsTotal"
      :page="jobPage"
      :total-pages="jobTotalPages"
      :authed="authed"
      :refreshing="refreshing"
      :now-ms="nowMs"
      :tiers="tiers"
      :worker-filter-options="workerFilterOptions"
      :copied-key="copiedKey"
      @query="queryJobsResetPage"
      @refresh="refreshJobs"
      @go-page="goPage"
      @open-job="openJob"
      @copy-text="copyText"
    />

    <StorageTab
      v-else-if="tab === 'storage'"
      :authed="authed"
      :telemetry="storageTelemetry"
      :workload="workloadAnalytics"
      :refreshing="refreshing"
      @open-login="openLoginModal"
      @refresh="refreshActive"
      @open-job="openJob"
    />

    <PolicyTab
      v-else-if="tab === 'policy'"
      :authed="authed"
      :admin-token="adminToken"
      :policy="timeoutBoostPolicy"
      :maintenance="maintenanceStatus"
      @open-login="openLoginModal"
      @policy-updated="(pol) => setPolicyCache(pol)"
      @maintenance-updated="
        (m) => {
          setMaintenanceCache(m);
          void refreshActive();
        }
      "
    />

    <TokensTab
      v-else-if="tab === 'tokens'"
      :authed="authed"
      :admin-token="adminToken"
      :tiers="tiers"
      :copied-key="copiedKey"
      @open-login="openLoginModal"
      @copy-text="copyText"
    />

    <JobDetailModal
      v-if="selectedJob"
      :job="selectedJob"
      :authed="authed"
      :admin-token="adminToken"
      :now-ms="nowMs"
      :copied-key="copiedKey"
      @close="selectedJob = null"
      @updated="(j) => (selectedJob = j)"
      @refresh-cluster="refreshActive"
      @cancel-job="cancelJob"
      @copy-text="copyText"
    />

    <!-- Admin Login Modal -->
    <div v-if="showLoginModal" class="modal-backdrop" @click.self="closeLoginModal">
      <div class="modal-dialog" style="max-width: 460px; max-height: auto" role="dialog" aria-modal="true">
        <div class="modal-header">
          <h3 style="margin: 0; display: inline-flex; align-items: center; gap: 6px; color: var(--text)">
            <Lock :size="15" />管理员登录
          </h3>
          <button class="btn secondary sm" @click="closeLoginModal"><X :size="14" /></button>
        </div>
        <div class="modal-body">
          <p class="sub" style="margin-top: 0; margin-bottom: 12px">
            请输入 Master 配置的 <span class="mono">CI_ADMIN_TOKEN</span> 以解锁节点操作、实时日志、取消任务、管理监控与 JWT 签发。
          </p>
          <div v-if="loginError" class="error-banner" style="margin-bottom: 10px">{{ loginError }}</div>
          <div style="display: flex; gap: 8px">
            <input
              v-model="tokenInput"
              type="password"
              class="input"
              style="flex: 1"
              placeholder="CI_ADMIN_TOKEN"
              autofocus
              @keyup.enter="loginAdmin"
            />
            <button class="btn" :disabled="loggingIn || !tokenInput.trim()" @click="loginAdmin">
              {{ loggingIn ? "验证中..." : "登录" }}
            </button>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>

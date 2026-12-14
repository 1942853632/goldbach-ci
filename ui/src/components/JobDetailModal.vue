<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from "vue";
import {
  AlertTriangle,
  ArrowDownToLine,
  Check,
  Copy,
  Download,
  ExternalLink,
  RefreshCw,
  X,
  Zap,
} from "lucide-vue-next";
import { apiFetch, type JobDetail, type JobTimeoutBoostResp } from "../api";
import {
  badgeClass,
  fmtDurationSec,
  fmtElapsed,
  fmtMs,
  fmtPoints,
  fmtTime,
  parseLogLines,
  pointsBadgeClass,
  taskWebUrl,
} from "../utils/format";

const props = defineProps<{
  job: JobDetail;
  authed: boolean;
  adminToken: string;
  nowMs: number;
  copiedKey: string;
}>();

const emit = defineEmits<{
  close: [];
  updated: [job: JobDetail];
  refreshCluster: [];
  cancelJob: [jobId: string, reason: string];
  copyText: [text: string, key: string];
}>();

const CANCEL_PRESETS = [
  {
    label: "未优化超时风险",
    reason:
      "管理员取消：当前提交未经优化（经线性外推将超过 CI 预算）。建议：1) 优先使用 decide +kernel 替代 decide / by reduce; rfl，避免 AST 与 .olean 体积膨胀；2) 压缩串行依赖链深度以提高多核并行度；3) 优先拆解子命题或复用已归档引理后重新提交。",
  },
  {
    label: "非内核 decide / 串行 DAG",
    reason:
      "管理员取消：检测到深串行依赖链或大量非内核 decide，编译/重放耗时过高。请将可并行模块扁平化并改用 decide +kernel 后重新提交。",
  },
  {
    label: "AST / .olean 膨胀",
    reason:
      "管理员取消：检测到 by reduce; rfl 或大项展开导致 .olean 与内存严重膨胀。请改用反射 + decide +kernel 精简证明项后重新提交。",
  },
  {
    label: "重复提交 / 已有归档",
    reason:
      "管理员取消：目标命题已有完成或归档提交，无需重复排队，请拉取最新主分支并转向其他开放任务。",
  },
];

const showCancelPanel = ref(false);
const cancelReason = ref("");
const cancelBusy = ref(false);

const logContent = ref("");
const logOffset = ref(0);
const logFinished = ref(false);
const logSearch = ref("");
const logErrorsOnly = ref(false);
const logAutoScroll = ref(true);
const logBoxEl = ref<HTMLDivElement | null>(null);

const jobBoostForm = ref({
  add_compile_hours: 0,
  add_replay_hours: 1,
  reason: "admin manual boost",
});
const jobBoostBusy = ref(false);
const jobBoostMsg = ref<{ kind: "ok" | "err"; text: string } | null>(null);

let logTimer: number | null = null;

const parsedLogLines = computed(() =>
  parseLogLines(logContent.value, logSearch.value, logErrorsOnly.value),
);

async function fetchLogChunk() {
  const prefix = props.authed ? "/api/admin/v1/jobs" : "/api/public/v1/jobs";
  const resp = await apiFetch<{
    offset: number;
    next_offset: number;
    total_bytes: number;
    content: string;
    finished: boolean;
  }>(
    `${prefix}/${encodeURIComponent(props.job.job_id)}/log?offset=${logOffset.value}`,
    props.authed ? props.adminToken : undefined,
  );
  if (resp.content) {
    logContent.value += resp.content;
    if (logAutoScroll.value) {
      await nextTick();
      if (logBoxEl.value) {
        logBoxEl.value.scrollTop = logBoxEl.value.scrollHeight;
      }
    }
  }
  logOffset.value = resp.next_offset;
  logFinished.value = resp.finished;
  if (resp.finished && ["queued", "running"].includes(props.job.status)) {
    const refreshed = await apiFetch<JobDetail>(
      `${prefix}/${encodeURIComponent(props.job.job_id)}`,
      props.authed ? props.adminToken : undefined,
    );
    emit("updated", refreshed);
  }
}

function resetLogState() {
  logContent.value = "";
  logOffset.value = 0;
  logFinished.value = false;
  logSearch.value = "";
  logErrorsOnly.value = false;
  jobBoostMsg.value = null;
  showCancelPanel.value = false;
  cancelReason.value = "";
  cancelBusy.value = false;
}

function submitCancel() {
  if (cancelBusy.value) return;
  cancelBusy.value = true;
  const reason = cancelReason.value.trim() || "cancelled by admin";
  emit("cancelJob", props.job.job_id, reason);
  showCancelPanel.value = false;
  cancelBusy.value = false;
}

watch(
  () => props.job.job_id,
  () => {
    resetLogState();
    void fetchLogChunk();
  },
  { immediate: true },
);

async function applyJobBoost(addCompileS: number, addReplayS: number, customReason?: string) {
  if (jobBoostBusy.value) return;
  if (addCompileS <= 0 && addReplayS <= 0) {
    jobBoostMsg.value = { kind: "err", text: "请至少增加编译或重放其中一项时长。" };
    return;
  }
  jobBoostBusy.value = true;
  jobBoostMsg.value = null;
  try {
    const res = await apiFetch<JobTimeoutBoostResp>(
      `/api/admin/v1/jobs/${encodeURIComponent(props.job.job_id)}/timeout-boost`,
      props.adminToken,
      {
        method: "POST",
        body: JSON.stringify({
          add_compile_timeout_s: addCompileS,
          add_replay_timeout_s: addReplayS,
          reason: (customReason ?? jobBoostForm.value.reason).trim() || "admin manual boost",
        }),
      },
    );
    jobBoostMsg.value = {
      kind: "ok",
      text: `已生效：编译上限 ${fmtDurationSec(res.effective_compile_timeout_s)} · 重放上限 ${fmtDurationSec(res.effective_replay_timeout_s)} · 整单 ${fmtDurationSec(res.effective_job_timeout_s)}（运行中任务将在下次心跳热生效）`,
    };
    emit("refreshCluster");
    const refreshed = await apiFetch<JobDetail>(
      `/api/admin/v1/jobs/${encodeURIComponent(props.job.job_id)}`,
      props.adminToken,
    );
    emit("updated", refreshed);
  } catch (err: unknown) {
    jobBoostMsg.value = { kind: "err", text: err instanceof Error ? err.message : String(err) };
  } finally {
    jobBoostBusy.value = false;
  }
}

function downloadLog() {
  const blob = new Blob([logContent.value], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `${props.job.job_id}.log`;
  a.click();
  URL.revokeObjectURL(url);
}

onMounted(() => {
  logTimer = window.setInterval(() => {
    if (!logFinished.value) void fetchLogChunk();
  }, 2500);
});

onUnmounted(() => {
  if (logTimer) clearInterval(logTimer);
});
</script>

<template>
  <div class="modal-backdrop" @click.self="emit('close')">
    <div class="modal-dialog" role="dialog" aria-modal="true">
      <div class="modal-header">
        <div>
          <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap">
            <h3 style="margin: 0; font-size: 16px; color: var(--text)">
              作业详情：<span class="mono">{{ job.job_id }}</span>
            </h3>
            <span class="badge" :class="badgeClass(job.status)">{{ job.status }}</span>
            <span
              v-if="job.task_points != null && job.task_points > 0"
              class="badge"
              :class="pointsBadgeClass(job.task_points)"
            >
              {{ fmtPoints(job.task_points) }}
            </span>
            <span class="badge b-info">{{ job.kind }}</span>
            <span class="badge b-muted">{{ job.tier }}</span>
            <a v-if="job.archive_pr_url" :href="job.archive_pr_url" target="_blank" class="badge b-ok">
              查看归档 PR <ExternalLink :size="11" />
            </a>
          </div>
          <div class="sub mono" style="margin-top: 6px">
            <a
              v-if="taskWebUrl(job.task_id)"
              :href="taskWebUrl(job.task_id)!"
              target="_blank"
              rel="noopener noreferrer"
              class="task-link"
              :title="`在新标签页打开主站题目：${job.task_id}`"
            >
              {{ job.task_id }} <ExternalLink :size="11" style="vertical-align: -1px" />
            </a>
            <span v-else>{{ job.task_id }}</span>
            · {{ job.module }} · @{{ job.submitter }}
            <span v-if="job.worker_id"> · worker={{ job.worker_id }}</span>
            <span v-if="job.model"> · model={{ job.model }}</span>
            <span v-if="job.harness"> · harness={{ job.harness }}</span>
          </div>
          <div class="sub" style="margin-top: 4px">
            创建 {{ fmtTime(job.created_at) }}
            <span v-if="job.started_at"> · 开始 {{ fmtTime(job.started_at) }}</span>
            <span v-if="job.finished_at"> · 完成 {{ fmtTime(job.finished_at) }}</span>
            <span v-else-if="job.status === 'running' && job.started_at" style="color: var(--warn)">
              · 已运行 {{ fmtElapsed(job.started_at, null, nowMs) }}
            </span>
          </div>
        </div>
        <div style="display: flex; gap: 8px; align-items: center">
          <button
            v-if="authed && ['queued', 'running'].includes(job.status)"
            class="btn danger sm"
            @click="showCancelPanel = !showCancelPanel"
          >
            {{ showCancelPanel ? "收起取消面板" : "取消作业" }}
          </button>
          <button class="btn secondary sm" @click="fetchLogChunk"><RefreshCw :size="13" />刷新日志</button>
          <button class="btn secondary sm" @click="emit('close')"><X :size="14" />关闭 (Esc)</button>
        </div>
      </div>

      <div class="modal-body">
        <div class="grid-4" v-if="job.metrics" style="margin-bottom: 14px">
          <div class="card">
            <h3>下载 / 补编 / 编译 / Leck</h3>
            <div class="mono">
              {{ fmtMs(job.metrics.cache_fetch_ms) }} / {{ fmtMs(job.metrics.dep_compile_ms) }} /
              {{ fmtMs(job.metrics.compile_ms) }} / {{ fmtMs(job.metrics.leck_replay_ms) }}
            </div>
            <div class="sub">总耗时 {{ fmtMs(job.metrics.total_ms) }}</div>
          </div>
          <div class="card">
            <h3>内存峰值 / .olean 体积</h3>
            <div class="mono">{{ (job.metrics.peak_mem_mb / 1024).toFixed(2) }} GiB / {{ job.metrics.olean_total_mb }} MiB</div>
            <div class="sub">文件数 {{ job.metrics.file_count }}</div>
          </div>
          <div class="card">
            <h3>外部依赖缓存</h3>
            <div class="mono">Hit {{ job.metrics.cache_hits }} / Miss {{ job.metrics.cache_misses }}</div>
            <div class="sub">冷补编回填 {{ job.metrics.dep_rebuilt_count }}</div>
          </div>
          <div class="card">
            <h3>状态 / 阶段 / 错误码</h3>
            <div class="mono">{{ job.verdict || job.status }} · {{ job.phase }}</div>
            <div class="sub">{{ job.error_code || job.phase_detail || "-" }}</div>
          </div>
        </div>

        <div v-if="job.frozen_statement">
          <div class="sub" style="margin-bottom: 4px">冻结命题 (frozen_statement)</div>
          <pre class="stmt-box">{{ job.frozen_statement }}</pre>
        </div>

        <div v-if="job.diagnostic" class="error-banner mono">{{ job.diagnostic }}</div>

        <!-- Admin Cancel With Feedback Panel -->
        <div
          v-if="showCancelPanel && authed && ['queued', 'running'].includes(job.status)"
          class="card"
          style="margin-bottom: 14px; padding: 12px 14px; border-color: rgba(239, 68, 68, 0.55)"
        >
          <div class="row-between" style="margin-bottom: 8px; gap: 8px; flex-wrap: wrap">
            <span style="font-weight: 600; color: var(--err)">取消作业并回传原因 / 优化建议</span>
            <span class="sub" style="margin: 0">将写入作业日志并作为 diagnostic 回传至主站与 CLI（无需封禁）</span>
          </div>
          <div style="display: flex; gap: 6px; flex-wrap: wrap; margin-bottom: 8px">
            <button
              v-for="p in CANCEL_PRESETS"
              :key="p.label"
              type="button"
              class="btn secondary sm"
              @click="cancelReason = p.reason"
            >
              {{ p.label }}
            </button>
          </div>
          <textarea
            v-model="cancelReason"
            class="input"
            rows="3"
            maxlength="2000"
            style="width: 100%; resize: vertical; font-size: 12px"
            placeholder="填写取消原因与优化指导（留空默认 cancelled by admin）..."
          ></textarea>
          <div style="display: flex; justify-content: flex-end; gap: 8px; margin-top: 8px">
            <button type="button" class="btn secondary sm" @click="showCancelPanel = false">放弃</button>
            <button type="button" class="btn danger sm" :disabled="cancelBusy" @click="submitCancel">
              确认取消并回传原因
            </button>
          </div>
        </div>

        <!-- Effective Timeout Budget & Live Admin Boost Panel -->
        <div
          v-if="job.effective_compile_timeout_s != null || (authed && ['queued', 'running'].includes(job.status) && ['verify_proof', 'refute'].includes(job.kind))"
          class="card"
          style="margin-bottom: 14px; padding: 12px 14px"
        >
          <div class="row-between" style="flex-wrap: wrap; gap: 8px">
            <div style="display: flex; align-items: center; gap: 10px; flex-wrap: wrap">
              <span style="font-weight: 600; display: inline-flex; align-items: center; gap: 5px">
                <Zap :size="14" style="color: var(--info)" />超时预算
              </span>
              <span class="mono sub" style="margin: 0">
                编译 {{ fmtDurationSec(job.effective_compile_timeout_s) }}
                <span v-if="(job.extra_compile_timeout_s || 0) > 0" style="color: var(--info)">
                  (+{{ fmtDurationSec(job.extra_compile_timeout_s) }})
                </span>
                · 重放 {{ fmtDurationSec(job.effective_replay_timeout_s) }}
                <span v-if="(job.extra_replay_timeout_s || 0) > 0" style="color: var(--info)">
                  (+{{ fmtDurationSec(job.extra_replay_timeout_s) }})
                </span>
                · 整单 {{ fmtDurationSec(job.effective_job_timeout_s) }}
              </span>
              <span v-if="job.timeout_boost_reason" class="badge b-muted">{{ job.timeout_boost_reason }}</span>
            </div>
            <div
              v-if="authed && ['queued', 'running'].includes(job.status) && ['verify_proof', 'refute'].includes(job.kind)"
              style="display: flex; gap: 6px; flex-wrap: wrap"
            >
              <button
                class="btn secondary sm"
                :disabled="jobBoostBusy || (job.status === 'running' && ['compiled', 'replaying'].includes(job.phase))"
                :title="job.status === 'running' && ['compiled', 'replaying'].includes(job.phase) ? '已过编译阶段' : '给当前任务追加 1 小时编译时长'"
                @click="applyJobBoost(3600, 0, 'admin quick +1h compile')"
              >
                +1h 编译
              </button>
              <button
                class="btn secondary sm"
                :disabled="jobBoostBusy"
                @click="applyJobBoost(0, 3600, 'admin quick +1h replay')"
              >
                +1h 重放
              </button>
              <button
                class="btn secondary sm"
                :disabled="jobBoostBusy"
                @click="applyJobBoost(0, 7200, 'admin quick +2h replay')"
              >
                +2h 重放
              </button>
            </div>
          </div>

          <div
            v-if="authed && ['queued', 'running'].includes(job.status) && ['verify_proof', 'refute'].includes(job.kind)"
            class="form-row"
            style="margin-top: 10px; gap: 8px; align-items: flex-end"
          >
            <div class="field">
              <label>自定义 +编译 (小时)</label>
              <input
                v-model.number="jobBoostForm.add_compile_hours"
                type="number"
                min="0"
                max="8"
                step="0.5"
                class="input mono"
                style="width: 110px; padding: 5px 8px"
                :disabled="job.status === 'running' && ['compiled', 'replaying'].includes(job.phase)"
              />
            </div>
            <div class="field">
              <label>自定义 +重放 (小时)</label>
              <input
                v-model.number="jobBoostForm.add_replay_hours"
                type="number"
                min="0"
                max="8"
                step="0.5"
                class="input mono"
                style="width: 110px; padding: 5px 8px"
              />
            </div>
            <div class="field" style="flex: 1; min-width: 160px">
              <label>备注原因</label>
              <input v-model="jobBoostForm.reason" class="input" style="padding: 5px 8px" placeholder="admin manual boost" />
            </div>
            <button
              class="btn sm"
              :disabled="jobBoostBusy"
              @click="
                applyJobBoost(
                  Math.round((Number(jobBoostForm.add_compile_hours) || 0) * 3600),
                  Math.round((Number(jobBoostForm.add_replay_hours) || 0) * 3600),
                )
              "
            >
              {{ jobBoostBusy ? "应用中..." : "应用加时" }}
            </button>
          </div>

          <div
            v-if="jobBoostMsg"
            :class="jobBoostMsg.kind === 'err' ? 'error-banner' : 'badge b-ok'"
            style="margin-top: 8px; display: block; padding: 6px 10px; font-size: 12px"
          >
            {{ jobBoostMsg.text }}
          </div>

          <div v-if="job.timeout_boost_history?.length" style="margin-top: 10px">
            <div class="sub" style="margin-bottom: 4px">加时审计记录 ({{ job.timeout_boost_history.length }})</div>
            <div class="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>时间</th>
                    <th>来源 / 操作人</th>
                    <th>编译增量</th>
                    <th>重放增量</th>
                    <th>原因</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="bh in job.timeout_boost_history" :key="bh.id">
                    <td class="mono sub">{{ fmtTime(bh.created_at) }}</td>
                    <td class="mono">{{ bh.source }} · {{ bh.actor || "-" }}</td>
                    <td class="mono">{{ bh.delta_compile_timeout_s ? `+${fmtDurationSec(bh.delta_compile_timeout_s)}` : "-" }}</td>
                    <td class="mono">{{ bh.delta_replay_timeout_s ? `+${fmtDurationSec(bh.delta_replay_timeout_s)}` : "-" }}</td>
                    <td class="sub">{{ bh.reason || "-" }}</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>
        </div>

        <div class="log-toolbar">
          <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap">
            <span class="sub" style="margin: 0">
              实时控制台日志 ({{ job.job_id }}.log · {{ logOffset }} bytes)
            </span>
            <span class="badge" :class="logFinished ? 'b-muted' : 'b-info'">
              {{ logFinished ? "已结束" : "实时拉取中" }}
            </span>
          </div>
          <div style="display: flex; align-items: center; gap: 6px; flex-wrap: wrap">
            <input
              v-model="logSearch"
              class="input mono"
              style="padding: 4px 8px; width: 170px; font-size: 12px"
              placeholder="筛选日志关键字..."
            />
            <button
              class="btn secondary sm"
              :class="{ 'active-toggle': logErrorsOnly }"
              @click="logErrorsOnly = !logErrorsOnly"
            >
              <AlertTriangle :size="13" />仅看错误/告警
            </button>
            <button
              class="btn secondary sm"
              :class="{ 'active-toggle': logAutoScroll }"
              @click="logAutoScroll = !logAutoScroll"
            >
              <ArrowDownToLine :size="13" />自动滚底
            </button>
            <button class="btn secondary sm" @click="emit('copyText', logContent, 'log')">
              <Check v-if="copiedKey === 'log'" :size="13" style="color: var(--ok)" />
              <Copy v-else :size="13" />{{ copiedKey === 'log' ? '已复制' : '复制' }}
            </button>
            <button class="btn secondary sm" @click="downloadLog">
              <Download :size="13" />下载
            </button>
          </div>
        </div>

        <div ref="logBoxEl" class="logbox">
          <div v-if="!logContent" class="sub">(等待日志输出...)</div>
          <div v-else-if="!parsedLogLines.length" class="sub">(无匹配日志行)</div>
          <div v-for="ln in parsedLogLines" :key="ln.no" class="log-line" :class="ln.cls">{{ ln.text || " " }}</div>
        </div>
      </div>
    </div>
  </div>
</template>

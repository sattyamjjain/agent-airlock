// agent-airlock's tool.call plugin for Amp. Save it as .amp/plugins/agent-airlock.ts (one
// project) or ~/.config/amp/plugins/agent-airlock.ts (every project).
//
// Every tool call that reaches tool.call is checked before it runs. The plugin writes the
// call as JSON to
//   airlock-hook --host amp   when AIRLOCK_SERVE_URL is set (asks airlock serve), else
//   airlock hook --host amp   (decides in-process under AIRLOCK_POLICY_FILE),
// and allows the call only when the hook exits 0. Exit 2 is Airlock's refusal: its stderr
// becomes the rejection message the model reads. Anything else (agent-airlock not
// installed, a crash, another exit status, no answer within the deadline, an input that is
// not a plain object) rejects too.
//
// When it loads, the plugin runs the same command once with --self-test, which decides no
// call: it checks that the policy loads, or that airlock serve answers. If that fails, the
// plugin writes an AIRLOCK line to the console (console.error, and amp.logger where Amp
// provides one) and rejects every call until Amp loads it again.
// The plugin API: https://ampcode.com/docs/plugin-api (ToolCall types `input` as
// Record<string, unknown>, not optional).

import { spawn } from "node:child_process"

const DEADLINE_MS = 30000
const MAX_STDERR = 65536

function refusal(why) {
  return `AIRLOCK_BLOCK: ${why}, so the call is refused.`
}

// Only an object made by `{}` or JSON.parse is read as the call's input: anything else
// (missing, null, an array, a string) would reach Airlock as something other than what runs.
function plainObject(value) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false
  const prototype = Object.getPrototypeOf(value)
  return prototype === Object.prototype || prototype === null
}

function kind(value) {
  if (value === null) return "null"
  if (Array.isArray(value)) return "an array"
  return typeof value === "object" ? "not a plain object" : typeof value
}

function run(command, args, body) {
  return new Promise((resolve) => {
    let child
    try {
      child = spawn(command, args, { stdio: ["pipe", "pipe", "pipe"], env: process.env })
    } catch (error) {
      resolve({ error })
      return
    }
    let stderr = ""
    let settled = false
    const finish = (result) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      resolve(result)
    }
    const timer = setTimeout(() => {
      child.kill("SIGKILL")
      finish({ timedOut: true })
    }, DEADLINE_MS)
    child.stdout.on("data", () => {})
    child.stderr.on("data", (chunk) => {
      if (stderr.length < MAX_STDERR) stderr += chunk
    })
    child.on("error", (error) => finish({ error }))
    child.on("close", (code, signal) => finish({ code, signal, stderr }))
    child.stdin.on("error", () => {})
    child.stdin.end(body)
  })
}

// Runs the hook commands in turn (the next only when one is not installed). Returns
// { ok: true }, { refusedWith: stderr } for exit 2, or { problem } for any other outcome.
async function ask(extra, body) {
  const hook = ["airlock", ["hook", "--host", "amp", ...extra]]
  const commands = process.env.AIRLOCK_SERVE_URL
    ? [["airlock-hook", ["--host", "amp", ...extra]], hook]
    : [hook]
  for (const [command, args] of commands) {
    const result = await run(command, args, body)
    if (result.error && result.error.code === "ENOENT") continue
    if (result.error) return { problem: `the Airlock hook could not start (${result.error.message})` }
    if (result.timedOut) return { problem: `the Airlock hook gave no answer in ${DEADLINE_MS / 1000} seconds` }
    if (result.code === 0) return { ok: true }
    if (result.code === 2) return { refusedWith: result.stderr.trim() }
    return { problem: `the Airlock hook failed (exit status ${result.code ?? result.signal})` }
  }
  return { problem: "agent-airlock is not installed where this plugin runs (pip install agent-airlock)" }
}

// The self-test, run once when the plugin loads: null when Airlock can decide calls, else
// what is wrong, which is also reported.
function selfTest(amp) {
  const tested = (async () => {
    const answer = await ask(["--self-test"], "")
    if (answer.ok) return null
    if (answer.problem !== undefined) return answer.problem
    return answer.refusedWith.replace(/^AIRLOCK(_BLOCK)?: /, "") || "the Airlock self-test failed"
  })().catch((error) => `the Airlock self-test failed (${error && error.message})`)
  return tested.then((problem) => {
    if (problem !== null) {
      const line =
        "AIRLOCK: the agent-airlock plugin cannot check tool calls, so it rejects every call " +
        `until the problem is fixed and Amp loads the plugin again: ${problem}`
      console.error(line)
      try {
        if (amp && amp.logger && typeof amp.logger.log === "function") amp.logger.log(line)
      } catch {}
    }
    return problem
  })
}

// The refusal text, or null when the call may run.
async function check(ready, call) {
  const problem = await ready
  if (problem !== null) return refusal(`Airlock's self-test when the plugin loaded failed (${problem})`)
  if (!plainObject(call.input)) {
    return refusal(`Amp gave the call's input as ${kind(call.input)}, not an object`)
  }
  let body
  try {
    body = JSON.stringify({ hook_event_name: "tool.call", ...call })
  } catch (error) {
    return refusal(`the call's input cannot be written as JSON (${error.message})`)
  }
  const answer = await ask([], body)
  if (answer.ok) return null
  if (answer.problem !== undefined) return refusal(answer.problem)
  return answer.refusedWith || "AIRLOCK_BLOCK: the call was refused."
}

export default function (amp) {
  const ready = selfTest(amp)
  amp.on("tool.call", async (event) => {
    let refused
    try {
      refused = await check(ready, {
        tool: event.tool,
        input: event.input,
        toolUseID: event.toolUseID,
        thread: { id: event.thread ? event.thread.id : undefined },
      })
    } catch (error) {
      refused = refusal(`the Airlock plugin failed (${error && error.message})`)
    }
    if (refused === null) return { action: "allow" }
    return { action: "reject-and-continue", message: refused }
  })
}

// agent-airlock's pre-tool-use plugin for OpenCode (1 and 2) and Kilo Code.
//
// Every tool call is checked before it runs. The plugin writes the call as JSON to
//   airlock-hook --host HOST   when AIRLOCK_SERVE_URL is set (asks airlock serve), else
//   airlock hook --host HOST   (decides in-process under AIRLOCK_POLICY_FILE),
// and lets the call run only when the hook exits 0. Exit 2 is Airlock's refusal: its
// stderr becomes the error the host reports to the model. Anything else (agent-airlock
// not installed, a crash, another exit status, no answer within the deadline, a call that
// cannot be written as JSON, arguments that are not a plain object) refuses the call too.
//
// When it loads, the plugin runs the same command once with --self-test, which decides no
// call: it checks that the policy loads, or that airlock serve answers. If that fails, the
// plugin writes an AIRLOCK line to the console (console.error) and refuses every call until
// the host loads it again, so a broken setup is reported once instead of call by call.
//
// OpenCode 2 reads `id` and `setup` (https://opencode.ai/docs/build/plugins/server); an
// error thrown in its execute.before hook rejects that call with the error's message.
// OpenCode 1 (the object form, 1.18.29 and later) and Kilo Code
// (https://kilo.ai/docs/automate/extending/plugins) read `server`, whose
// "tool.execute.before" hook blocks the call by throwing. HOST is "opencode" unless
// AIRLOCK_HOOK_HOST or the plugin's `host` option says "kilo".
//
// The module has a default export only: older OpenCode 1 releases load every exported
// function as a plugin.

import { spawn } from "node:child_process"

const HOSTS = new Set(["opencode", "kilo"])
const DEADLINE_MS = 30000
const MAX_STDERR = 65536

function refusal(why) {
  return new Error(`AIRLOCK_BLOCK: ${why}, so the call is refused.`)
}

function hostFrom(options) {
  const option = options && typeof options.host === "string" ? options.host : ""
  return process.env.AIRLOCK_HOOK_HOST || option || "opencode"
}

// Only an object made by `{}` or JSON.parse is read as the call's arguments: anything else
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

function commands(host, extra) {
  const hook = ["airlock", ["hook", "--host", host, ...extra]]
  if (process.env.AIRLOCK_SERVE_URL) return [["airlock-hook", ["--host", host, ...extra]], hook]
  return [hook]
}

// Runs the hook commands in turn (the next only when one is not installed). Returns
// { ok: true }, { refusedWith: stderr } for exit 2, or { problem } for any other outcome.
async function ask(host, extra, body) {
  for (const [command, args] of commands(host, extra)) {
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
// what is wrong, which is also written to the console.
function selfTest(host) {
  const tested = (async () => {
    if (!HOSTS.has(host)) return `the Airlock plugin was configured for an unknown host (${host})`
    const answer = await ask(host, ["--self-test"], "")
    if (answer.ok) return null
    if (answer.problem !== undefined) return answer.problem
    return answer.refusedWith.replace(/^AIRLOCK(_BLOCK)?: /, "") || "the Airlock self-test failed"
  })().catch((error) => `the Airlock self-test failed (${error && error.message})`)
  return tested.then((problem) => {
    if (problem !== null) {
      console.error(
        `AIRLOCK: the agent-airlock plugin cannot check tool calls, so it refuses every call ` +
          `until the problem is fixed and ${host} loads the plugin again: ${problem}`,
      )
    }
    return problem
  })
}

async function check(host, ready, call) {
  const problem = await ready
  if (problem !== null) throw refusal(`Airlock's self-test when the plugin loaded failed (${problem})`)
  if (!plainObject(call.args)) {
    throw refusal(`the host gave the call's arguments as ${kind(call.args)}, not an object`)
  }
  let body
  try {
    body = JSON.stringify({ hook_event_name: "tool.execute.before", ...call })
  } catch (error) {
    throw refusal(`the call's arguments cannot be written as JSON (${error.message})`)
  }
  const answer = await ask(host, [], body)
  if (answer.ok) return
  if (answer.problem !== undefined) throw refusal(answer.problem)
  throw new Error(answer.refusedWith || "AIRLOCK_BLOCK: the call was refused.")
}

export default {
  id: "agent-airlock",

  // OpenCode 2.
  async setup(ctx) {
    const host = hostFrom(ctx.options)
    const ready = selfTest(host)
    await ctx.tool.hook("execute.before", async (event) => {
      await check(host, ready, {
        tool: event.tool,
        args: event.input,
        sessionID: event.sessionID,
        callID: event.id,
        agent: event.agent,
      })
    })
  },

  // OpenCode 1 and Kilo Code. `directory` is the session's working directory.
  async server(ctx, options) {
    const host = hostFrom(options)
    const cwd = ctx && typeof ctx.directory === "string" ? ctx.directory : undefined
    const ready = selfTest(host)
    return {
      "tool.execute.before": async (input, output) => {
        await check(host, ready, {
          tool: input.tool,
          args: output ? output.args : undefined,
          sessionID: input.sessionID,
          callID: input.callID,
          cwd,
        })
      },
    }
  },
}

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

namespace AgentAirlock.Client.Tests;

/// <summary>Where the checkout is: <c>AIRLOCK_REPO</c>, else the first parent holding the door vectors.</summary>
internal static class Repo
{
    public static string Root { get; } = Find();

    private static string Find()
    {
        string? configured = Environment.GetEnvironmentVariable("AIRLOCK_REPO");
        if (!string.IsNullOrEmpty(configured))
        {
            return Path.GetFullPath(configured);
        }
        for (DirectoryInfo? dir = new(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            if (Directory.Exists(Path.Combine(dir.FullName, "conformance", "door_vectors", "v1")))
            {
                return dir.FullName;
            }
        }
        throw new InvalidOperationException("the agent-airlock checkout was not found; set AIRLOCK_REPO");
    }

    public static string Python()
    {
        string? configured = Environment.GetEnvironmentVariable("AIRLOCK_PYTHON");
        if (!string.IsNullOrEmpty(configured))
        {
            return configured;
        }
        string venv = Path.Combine(Root, ".venv", "bin", "python");
        return File.Exists(venv) ? venv : "python3";
    }
}

/// <summary>
/// A real <c>airlock serve</c>, started from the checkout for one test. A server that does
/// not start fails the test: it is never skipped.
/// </summary>
internal sealed class LiveServer : IDisposable
{
    public static readonly string Token = new('t', 40);
    private static readonly Regex Listening = new(@"listening on (\S+)");

    private readonly Process _process;
    private readonly DirectoryInfo _dir;

    private LiveServer(Process process, string url, DirectoryInfo dir)
    {
        _process = process;
        Url = url;
        _dir = dir;
    }

    public string Url { get; }

    public static async Task<LiveServer> StartAsync(string policyJson, bool tcp)
    {
        DirectoryInfo dir = Directory.CreateTempSubdirectory("alk-"); // owner-only (700) on Unix
        string policy = Path.Combine(dir.FullName, "policy.json");
        await File.WriteAllTextAsync(policy, policyJson);
        OwnerOnly(policy);
        var start = new ProcessStartInfo(Repo.Python())
        {
            RedirectStandardError = true,
            RedirectStandardOutput = true,
            UseShellExecute = false,
        };
        foreach (string arg in new[] { "-m", "agent_airlock.cli", "serve", "--policy", policy })
        {
            start.ArgumentList.Add(arg);
        }
        string url = "";
        if (tcp)
        {
            string tokenFile = Path.Combine(dir.FullName, "token");
            await File.WriteAllTextAsync(tokenFile, Token + "\n");
            OwnerOnly(tokenFile);
            foreach (string arg in new[] { "--port", "0", "--token-file", tokenFile })
            {
                start.ArgumentList.Add(arg);
            }
        }
        else
        {
            string socket = Path.Combine(dir.FullName, "s.sock");
            start.ArgumentList.Add("--socket");
            start.ArgumentList.Add(socket);
            url = "unix:" + socket;
        }
        start.Environment["AIRLOCK_STATE_DIR"] = Path.Combine(dir.FullName, "state");
        start.Environment["AIRLOCK_AUDIT_LOG_PATH"] = Path.Combine(dir.FullName, "audit.json");

        var process = new Process { StartInfo = start };
        var listening = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        var stderr = new StringBuilder();
        process.ErrorDataReceived += (_, e) =>
        {
            if (e.Data is null)
            {
                listening.TrySetException(new InvalidOperationException("airlock serve exited"));
                return;
            }
            lock (stderr)
            {
                stderr.AppendLine(e.Data);
            }
            Match m = Listening.Match(e.Data);
            if (m.Success)
            {
                listening.TrySetResult(m.Groups[1].Value);
            }
        };
        process.OutputDataReceived += (_, _) => { };
        process.Start();
        process.BeginErrorReadLine();
        process.BeginOutputReadLine();
        string address;
        try
        {
            address = await listening.Task.WaitAsync(TimeSpan.FromSeconds(30));
        }
        catch (Exception e)
        {
            try
            {
                process.Kill(entireProcessTree: true);
            }
            catch (InvalidOperationException)
            {
                // already gone
            }
            lock (stderr)
            {
                throw new InvalidOperationException($"airlock serve did not start ({start.FileName}):\n{stderr}", e);
            }
        }
        if (tcp)
        {
            url = address.StartsWith("http", StringComparison.Ordinal) ? address : "http://" + address;
        }
        return new LiveServer(process, url, dir);
    }

    /// <summary>Mode 0600: airlock serve refuses a token file others can read.</summary>
    private static void OwnerOnly(string path)
    {
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
    }

    public AirlockClient Client() =>
        new(new AirlockClientOptions { Url = Url, Token = Url.StartsWith("unix:", StringComparison.Ordinal) ? null : Token });

    public void Dispose()
    {
        try
        {
            if (!_process.HasExited)
            {
                _process.Kill(entireProcessTree: true);
                _process.WaitForExit(10_000);
            }
        }
        catch (InvalidOperationException)
        {
            // already gone
        }
        _process.Dispose();
        try
        {
            _dir.Delete(recursive: true);
        }
        catch (IOException)
        {
            // a file the server still held; the temp directory is cleaned later
        }
    }
}

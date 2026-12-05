"""0.11.0: ``ShellCommandPolicy(quantum_vulnerable="ask" | "deny")``.

A policy can ask about, or deny, a command that generates a classical (Shor-breakable) key
or narrows ssh's key exchange to a classical algorithm. Generation is read from the
command line as OpenSSH 10.5's ``ssh-keygen`` and OpenSSL 3.0 / 4.1 read it (both
defaults are classical: ed25519 and RSA), and ssh's ``-o KexAlgorithms`` as ``ssh -G``
reads it. A value the shell decides in one of those places counts, and so does xargs
input. With the field unset (the default) nothing is read and nothing changes.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from agent_airlock import Airlock, AirlockConfig, SecurityPolicy, ShellCommandPolicy
from agent_airlock import shell_command_policy as module
from agent_airlock.conformance.decision_log import DecisionLog
from agent_airlock.oversight import OversightRequest, OversightResponse, OversightVerdict
from agent_airlock.policy_presets import shell_command_defaults

RULE = "quantum_vulnerable"


def _policy(mode: str | None, **kwargs: Any) -> ShellCommandPolicy:
    """A policy that allows anything no rule names, so only ``quantum_vulnerable`` decides."""
    return ShellCommandPolicy(default="allow", quantum_vulnerable=mode, **kwargs)  # type: ignore[arg-type]


#: (command, the program named, words the detail says)
FINDINGS = [
    ("ssh-keygen", "ssh-keygen", "classical ed25519 key, its default type"),
    ("ssh-keygen -f k -N ''", "ssh-keygen", "classical ed25519 key, its default type"),
    ("ssh-keygen -t rsa -b 4096 -f k", "ssh-keygen", "classical rsa key"),
    ("ssh-keygen -qt rsa", "ssh-keygen", "classical rsa key"),
    ("ssh-keygen -trsa", "ssh-keygen", "classical rsa key"),
    ("ssh-keygen -t RSA", "ssh-keygen", "classical rsa key"),
    ("ssh-keygen -t ecdsa -b 521", "ssh-keygen", "classical ecdsa key"),
    ("ssh-keygen -t ed25519-sk", "ssh-keygen", "classical ed25519-sk key"),
    ("ssh-keygen -t ssh-rsa", "ssh-keygen", "a type that is not post-quantum"),
    ("ssh-keygen -t rsa -t mldsa44-ed25519", "ssh-keygen", "classical rsa key"),
    ("ssh-keygen -A", "ssh-keygen", "every default type, classical ones included"),
    ("ssh-keygen -l -A", "ssh-keygen", "every default type"),
    ("ssh-keygen -M generate -O bits=3072 cand", "ssh-keygen", "group-exchange parameters"),
    ("openssl genrsa 2048", "openssl", "classical RSA key"),
    ("openssl genrsa -out k.pem 4096", "openssl", "classical RSA key"),
    ("openssl gendsa p.pem", "openssl", "classical DSA key"),
    ("openssl dhparam 2048", "openssl", "Diffie-Hellman parameters"),
    ("openssl dhparam -out dh.pem -2", "openssl", "Diffie-Hellman parameters"),
    ("openssl ecparam -name prime256v1 -genkey -out k", "openssl", "classical EC key"),
    ("openssl dsaparam -genkey 2048", "openssl", "classical DSA key"),
    ("openssl genpkey -algorithm RSA -out k.pem", "openssl", "not ML-DSA, ML-KEM or SLH-DSA"),
    ("openssl genpkey -algorithm ED25519", "openssl", "not ML-DSA, ML-KEM or SLH-DSA"),
    ("openssl genpkey --algorithm=EC", "openssl", "not ML-DSA, ML-KEM or SLH-DSA"),
    ("openssl genpkey -algorithm=X25519", "openssl", "not ML-DSA, ML-KEM or SLH-DSA"),
    ("openssl genpkey -paramfile p.pem", "openssl", "-paramfile generates a classical key"),
    ("openssl req -new -newkey rsa:2048 -nodes -keyout k -out r", "openssl", "req -newkey"),
    ("openssl req -newkey 2048 -keyout k", "openssl", "req -newkey"),
    ("openssl req -x509 -newkey ec:p.pem -keyout k", "openssl", "req -newkey"),
    ("openssl req -new -subj /CN=x -keyout k", "openssl", "classical RSA key, its default"),
    ("openssl req -x509 -days 3 -subj /CN=x", "openssl", "classical RSA key, its default"),
    ("openssl req -CA ca.pem -CAkey ca.key -subj /CN=x", "openssl", "its default"),
    ("ssh -o KexAlgorithms=curve25519-sha256 host", "ssh", "classical key exchange first"),
    ("ssh -oKexAlgorithms=ecdh-sha2-nistp256 host", "ssh", "classical key exchange first"),
    ('ssh -o "KexAlgorithms curve25519-sha256" host', "ssh", "classical key exchange first"),
    ("ssh -o 'kexalgorithms = curve25519-sha256' host", "ssh", "classical key exchange first"),
    ("""ssh -o '"KexAlgorithms" curve25519-sha256' h""", "ssh", "classical key exchange first"),
    ("ssh -o '=KexAlgorithms=curve25519-sha256' h", "ssh", "classical key exchange first"),
    ("ssh -o KexAlgorithms='\"curve25519-sha256\"' h", "ssh", "classical key exchange first"),
    ("ssh -o KexAlgorithms=,curve25519-sha256 h", "ssh", "classical key exchange first"),
    (
        "ssh -o KexAlgorithms=curve25519-sha256,mlkem768x25519-sha256 host",
        "ssh",
        "classical key exchange first",
    ),
    ("ssh -o KexAlgorithms=^curve25519-sha256 host", "ssh", "classical key exchange first"),
    ("ssh -o KexAlgorithms=-mlkem768x25519-sha256 host", "ssh", "removes a post-quantum"),
    ("ssh -o KexAlgorithms=-*25519* host", "ssh", "removes a post-quantum"),
    ("ssh -o KexAlgorithms=-sntrup761x25519-sha512@openssh.com h", "ssh", "removes"),
    ("ssh -p 22 host -o KexAlgorithms=curve25519-sha256", "ssh", "classical key exchange"),
    ("scp -o KexAlgorithms=curve25519-sha256 a b:c", "scp", "classical key exchange first"),
    ("scp a b:c -o KexAlgorithms=curve25519-sha256", "scp", "classical key exchange first"),
    ("sftp -oKexAlgorithms=curve25519-sha256 host", "sftp", "classical key exchange first"),
]

#: Commands that generate a post-quantum key, generate none, or keep a post-quantum key
#: exchange first: they pass to whatever the rest of the policy says.
NOT_FINDINGS = [
    "ssh-keygen -t mldsa44-ed25519 -f k",
    "ssh-keygen -t MLDSA44-ED25519 -f k",
    'ssh-keygen -t mldsa44-ed25519 -f "$HOME/.ssh/id" -C "$USER"',
    "ssh-keygen -l -f k",
    "ssh-keygen -lf k.pub",
    "ssh-keygen -y -f k",
    "ssh-keygen -p -f k",
    "ssh-keygen -R host",
    'ssh-keygen -F "$HOST"',
    "ssh-keygen -s ca -I id -n user k.pub",
    "ssh-keygen -Y sign -f k -n file data",
    "ssh-keygen -M screen -f cand moduli",
    "ssh-keygen -K",
    "openssl genpkey -algorithm ML-DSA-65",
    "openssl genpkey -algorithm ML-DSA-87 -out k.pem",
    "openssl genpkey -algorithm ML-KEM-768 -out k",
    "openssl genpkey -algorithm SLH-DSA-SHA2-128s",
    "openssl genpkey -algorithm mldsa44",
    'openssl genpkey -algorithm ML-DSA-65 -out "$KEY"',
    "openssl req -new -key k.pem -out r.csr",
    "openssl req -new -key k.pem -newkey rsa:2048",
    "openssl req -new -newkey ML-DSA-65 -keyout k -out r",
    "openssl req -x509 -in r.csr -key k.pem -out c.pem",
    "openssl req -in r.csr -noout -text",
    "openssl x509 -in c.pem -noout -subject",
    "openssl dgst -sha256 f",
    "openssl dhparam -in dh.pem -check -noout",
    "openssl ecparam -name prime256v1 -out p.pem",
    "openssl ecparam -list_curves",
    "openssl version",
    "ssh -o KexAlgorithms=+sntrup761x25519-sha512 host",
    "ssh -o KexAlgorithms=+curve25519-sha256 host",
    "ssh -o KexAlgorithms=mlkem768x25519-sha256,curve25519-sha256 host",
    "ssh -o KexAlgorithms=sntrup761x25519-sha512@openssh.com host",
    "ssh -o KexAlgorithms=^mlkem768x25519-sha256 host",
    "ssh -o KexAlgorithms=-diffie-hellman-group14-sha256 host",
    "ssh -o 'KexAlgorithms mlkem768x25519-sha256' host",
    "ssh -o ConnectTimeout=5 -o 'User=$USER' host",
    "ssh host",
    "ssh -p 2222 -i ~/.ssh/id user@host uptime",
    "ssh host ls $DIR",
    "scp host:/var/log/*.log .",
    "sftp host",
    "xargs -n1 ssh-keygen -lf",
    "xargs -n1 openssl x509 -noout -subject -in",
    "xargs ssh host uptime",
    r"find . -name '*.pub' -exec ssh-keygen -lf {} \;",
    "xargs sh -c 'ssh-keygen -t mldsa44-ed25519 -f k'",  # xargs input is $0, $1 there
    "git status",
]

#: A value the shell (or xargs) decides where the algorithm, the mode or an option is read:
#: counted, since it may be anything.
UNDECIDED = [
    ('ssh-keygen -t "$T"', "ssh-keygen", "-t names is not known before it runs"),
    ("ssh-keygen -t ${T}", "ssh-keygen", "-t names is not known before it runs"),
    ("ssh-keygen -t mldsa44-ed25519 $EXTRA", "ssh-keygen", "options are not known"),
    ('ssh-keygen -t mldsa44-ed25519 "$X" -f k', "ssh-keygen", "options are not known"),
    ("ssh-keygen -t mldsa44-ed25519 -q$X", "ssh-keygen", "options are not known"),
    ("ssh-keygen -t mldsa44-ed25519 *", "ssh-keygen", "options are not known"),
    ('ssh-keygen -M "$MODE" cand', "ssh-keygen", "group-exchange parameters"),
    ("xargs ssh-keygen", "ssh-keygen", "options are not known"),
    ("xargs ssh-keygen -t mldsa44-ed25519 -f", "ssh-keygen", "options are not known"),
    ("ssh-keygen -t", "ssh-keygen", "options cannot be read"),
    ('openssl genpkey -algorithm "$A"', "openssl", "algorithm openssl genpkey names"),
    ("openssl genpkey -algorithm ML-DSA-65 $OPTS", "openssl", "options are not known"),
    ('openssl req -new -newkey "$ALG":p.pem', "openssl", "algorithm openssl req -newkey"),
    ('openssl "$CMD" -out k', "openssl", "the openssl command is not known"),
    ("openssl ecparam -name prime256v1 $X", "openssl", "options are not known"),
    ("openssl dhparam -in dh.pem $X", "openssl", "Diffie-Hellman parameters"),  # a size
    ("openssl genpkey -algorithm", "openssl", "options cannot be read"),
    ("openssl", "openssl", "may read its commands from stdin"),
    ("xargs openssl", "openssl", "the openssl command is not known"),
    ("xargs openssl genpkey -algorithm ML-DSA-65", "openssl", "options are not known"),
    ('ssh -o "KexAlgorithms=$K" host', "ssh", "-o setting is not known"),
    ('ssh -o "$OPT" host', "ssh", "-o setting is not known"),
    ("ssh -o KexAlgorithms=-{mlkem*,x} host", "ssh", "-o setting is not known"),
    ("ssh $SSH_OPTS host", "ssh", "options are not known"),
    ('ssh "$HOST" uptime', "ssh", "options are not known"),
    ("ssh -o KexAlgorithms=mlkem* host", "ssh", "KexAlgorithms cannot be read"),
    ("ssh -o KexAlgorithms host", "ssh", "KexAlgorithms cannot be read"),
    ("ssh -o 'KexAlgorithms a b' host", "ssh", "KexAlgorithms cannot be read"),
    ("xargs ssh host", "ssh", "options are not known"),
    ("xargs -I{} ssh {} uptime", "ssh", "options are not known"),
    ("scp *.txt host:", "scp", "options are not known"),
]

#: Where the walk finds the program: wrappers, launched lines, any directory.
REACHED = [
    ("sudo env ssh-keygen -t rsa", "ssh-keygen"),
    ("sudo -u root ssh-keygen -t ecdsa", "ssh-keygen"),
    ("env -i ssh-keygen -t rsa", "ssh-keygen"),
    ("timeout 5 openssl genrsa 2048", "openssl"),
    ("nohup openssl genrsa 2048", "openssl"),
    ("bash -c 'cd /tmp && ssh-keygen -t rsa -f k'", "ssh-keygen"),
    (r"find . -name x -exec ssh-keygen -t rsa -f {} \;", "ssh-keygen"),
    ("ls; ssh-keygen -t rsa", "ssh-keygen"),
    ("/usr/bin/ssh-keygen -t rsa", "ssh-keygen"),
    ("/opt/homebrew/opt/openssh/bin/ssh-keygen -t rsa", "ssh-keygen"),
    ("/opt/homebrew/opt/openssl@3/bin/openssl genrsa", "openssl"),
    ("openssl3 genrsa 2048", "openssl"),
    ('rsync -e "ssh -o KexAlgorithms=curve25519-sha256" a b:c', "ssh"),
    ("git -c core.sshCommand='ssh -o KexAlgorithms=curve25519-sha256' fetch", "ssh"),
    ("/usr/bin/ssh -o KexAlgorithms=curve25519-sha256 h", "ssh"),
    ("/opt/x/ssh -F ./cfg h", "ssh"),
]


class TestFindings:
    @pytest.mark.parametrize("mode", ["ask", "deny"])
    @pytest.mark.parametrize(("command", "program", "says"), FINDINGS)
    def test_a_classical_key_or_key_exchange_counts(
        self, mode: str, command: str, program: str, says: str
    ) -> None:
        decision = _policy(mode).decide(command)
        assert (decision.verdict, decision.rule, decision.program) == (mode, RULE, program)
        assert says in decision.detail
        assert decision.detail.endswith("(quantum-vulnerable)")

    @pytest.mark.parametrize("mode", ["ask", "deny"])
    @pytest.mark.parametrize("command", NOT_FINDINGS)
    def test_a_post_quantum_or_no_key_passes_to_the_rest_of_the_policy(
        self, mode: str, command: str
    ) -> None:
        decision = _policy(mode).decide(command)
        assert (decision.verdict, decision.rule) != (mode, RULE), decision.detail
        assert decision.verdict == "allow", command

    @pytest.mark.parametrize("mode", ["ask", "deny"])
    @pytest.mark.parametrize(("command", "program", "says"), UNDECIDED)
    def test_what_the_shell_decides_there_counts(
        self, mode: str, command: str, program: str, says: str
    ) -> None:
        decision = _policy(mode).decide(command)
        assert (decision.verdict, decision.rule, decision.program) == (mode, RULE, program)
        assert says in decision.detail and "quantum-vulnerable" in decision.detail

    @pytest.mark.parametrize(("command", "program"), REACHED)
    def test_it_reads_every_command_the_walk_follows(self, command: str, program: str) -> None:
        decision = _policy("deny").decide(command)
        assert (decision.verdict, decision.rule, decision.program) == ("deny", RULE, program)

    @pytest.mark.parametrize(
        "command",
        [
            "strace ssh-keygen -t rsa",  # an unknown wrapper: only deny and ask rules look past it
            "echo ssh-keygen -t rsa",
            "man ssh-keygen",
            "grep -r 'openssl genrsa' docs",
        ],
    )
    def test_a_program_named_only_in_another_command_s_words_is_not_read(
        self, command: str
    ) -> None:
        assert _policy("deny").decide(command).verdict == "allow"

    def test_the_detail_never_repeats_an_argument(self) -> None:
        decision = _policy("deny").decide("ssh-keygen -t rsa -f /home/me/secret-key -C me@x")
        assert "secret-key" not in decision.detail and "me@x" not in decision.detail
        decision = _policy("deny").decide("ssh-keygen -t not-a-real-type-xyz")
        assert "xyz" not in decision.detail
        decision = _policy("deny").decide("openssl genpkey -algorithm SECRETALG -pass pass:pw")
        assert "SECRETALG" not in decision.detail and "pw" not in decision.detail
        decision = _policy("deny").decide("ssh -o KexAlgorithms=curve25519-sha256 my.host")
        assert "my.host" not in decision.detail and "curve25519" not in decision.detail

    def test_an_unanalyzable_command_stays_refused_as_before(self) -> None:
        for mode in ("ask", "deny", None):
            decision = _policy(mode).decide("ssh-keygen -t $(cat type.txt)")
            assert (decision.verdict, decision.rule) == ("deny", "unanalyzable")
            decision = _policy(mode).decide("ssh -F ./cfg -o KexAlgorithms=x h")
            assert (decision.verdict, decision.rule) == ("deny", "unanalyzable")


class TestUnset:
    COMMANDS = [command for command, _, _ in FINDINGS + UNDECIDED] + [c for c, _ in REACHED]

    @pytest.mark.parametrize("command", COMMANDS)
    @pytest.mark.parametrize(
        "kwargs",
        [
            {"default": "allow"},
            {"default": "deny", "allow": ("ssh-keygen *", "openssl *", "ssh *")},
            {"default": "ask", "ask": ("sudo",), "deny": ("rm",)},
        ],
    )
    def test_unset_changes_no_verdict(self, command: str, kwargs: dict[str, Any]) -> None:
        before = ShellCommandPolicy(**kwargs).decide(command)
        assert ShellCommandPolicy(**kwargs, quantum_vulnerable=None).decide(command) == before
        assert before.rule != RULE

    def test_unset_reads_nothing(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def boom(walk: Any) -> None:
            raise AssertionError("the reader ran")

        monkeypatch.setattr(module, "_quantum_finding", boom)
        assert ShellCommandPolicy(default="allow").decide("ssh-keygen -t rsa").verdict == "allow"
        with pytest.raises(AssertionError, match="the reader ran"):
            _policy("ask").decide("ssh-keygen -t rsa")


class TestVerdictOrder:
    def test_ask_asks_over_an_allow_rule(self) -> None:
        policy = ShellCommandPolicy(allow=("ssh-keygen *", "ssh-keygen"), quantum_vulnerable="ask")
        assert policy.decide("ssh-keygen -t mldsa44-ed25519 -f k").verdict == "allow"
        decision = policy.decide("ssh-keygen -t rsa -f k")
        assert (decision.verdict, decision.rule) == ("ask", RULE)
        decision = policy.decide("ssh-keygen")
        assert (decision.verdict, decision.rule) == ("ask", RULE)

    def test_deny_denies_over_an_allow_rule_and_an_ask_rule(self) -> None:
        policy = ShellCommandPolicy(
            allow=("openssl *",), ask=("openssl genrsa",), quantum_vulnerable="deny"
        )
        decision = policy.decide("openssl genrsa 2048")
        assert (decision.verdict, decision.rule) == ("deny", RULE)

    def test_ask_does_not_lower_a_denial(self) -> None:
        policy = ShellCommandPolicy(allow=("ls",), quantum_vulnerable="ask")  # default deny
        decision = policy.decide("ssh-keygen -t rsa")
        assert (decision.verdict, decision.rule) == ("deny", "default")

    def test_an_ask_rule_that_already_asks_keeps_its_rule(self) -> None:
        policy = ShellCommandPolicy(ask=("ssh-keygen",), quantum_vulnerable="ask")
        decision = policy.decide("ssh-keygen -t rsa")
        assert (decision.verdict, decision.rule) == ("ask", "ssh-keygen")

    def test_a_deny_rule_decides_first(self) -> None:
        policy = ShellCommandPolicy(default="allow", deny=("ssh-keygen",), quantum_vulnerable="ask")
        decision = policy.decide("ssh-keygen -t rsa")
        assert (decision.verdict, decision.rule) == ("deny", "ssh-keygen")

    def test_a_denied_redirection_decides_first(self) -> None:
        decision = _policy("deny").decide("ssh-keygen -t rsa > /etc/passwd")
        assert (decision.verdict, decision.rule) == ("deny", "redirect /etc/*")

    def test_deny_comes_before_an_undecided_redirection_s_ask(self) -> None:
        policy = _policy("deny", ask=("sudo",))
        assert policy.decide("ls > $OUT").verdict == "ask"
        decision = policy.decide("ssh-keygen -t rsa > $OUT")
        assert (decision.verdict, decision.rule) == ("deny", RULE)

    def test_the_worst_argument_decides(self) -> None:
        policy = _policy("ask", command_args=("command", "cleanup"))
        decision = policy.evaluate({"command": "ls", "cleanup": "openssl genrsa 2048"})
        assert decision is not None
        assert (decision.verdict, decision.argument, decision.rule) == ("ask", "cleanup", RULE)


def _approver(verdict: OversightVerdict) -> Any:
    asked: list[OversightRequest] = []

    def approve(request: OversightRequest) -> OversightResponse:
        asked.append(request)
        return OversightResponse(request_id=request.request_id, verdict=verdict)

    approve.asked = asked  # type: ignore[attr-defined]
    return approve


#: Every tool allowed on purpose, so the empty-allowlist warning stays quiet.
_ANY: dict[str, Any] = {"allowed_tools": ["*"]}


def _shell(policy: SecurityPolicy, **airlock: Any) -> Any:
    @Airlock(policy=policy, **airlock)
    def run_shell(command: str) -> str:
        return f"ran {command}"

    return run_shell


def _reason(result: Any) -> str | None:
    if isinstance(result, dict) and result.get("success") is False:
        return str(result.get("metadata", {}).get("violation_type") or result["block_reason"])
    return None


class TestOnTheCallPath:
    def test_ask_with_no_approver_is_refused(self) -> None:
        run = _shell(SecurityPolicy(**_ANY, shell_command_policy=_policy("ask")))
        assert _reason(run(command="ssh-keygen -t rsa -f k")) == "escalation_required"
        assert run(command="ssh-keygen -t mldsa44-ed25519 -f k") == (
            "ran ssh-keygen -t mldsa44-ed25519 -f k"
        )

    def test_ask_goes_to_the_approver(self) -> None:
        approve = _approver(OversightVerdict.GRANT)
        run = _shell(SecurityPolicy(**_ANY, shell_command_policy=_policy("ask"), approver=approve))
        assert run(command="openssl genrsa 2048") == "ran openssl genrsa 2048"
        assert approve.asked[0].args["escalation_rule"] == "shell_command"

    def test_deny_is_refused_as_a_denied_command(self) -> None:
        approve = _approver(OversightVerdict.GRANT)
        policy = SecurityPolicy(**_ANY, shell_command_policy=_policy("deny"), approver=approve)
        result = _shell(policy)(command="ssh -o KexAlgorithms=curve25519-sha256 my.host")
        assert _reason(result) == "shell_command_denied"
        assert "KexAlgorithms puts a classical key exchange first" in result["error"]
        assert "my.host" not in result["error"]
        assert approve.asked == []

    def test_the_decision_record_names_step_2_77(self, tmp_path: Path) -> None:
        log = DecisionLog(tmp_path / "decisions.jsonl")
        run = _shell(
            SecurityPolicy(**_ANY, shell_command_policy=_policy("deny")),
            config=AirlockConfig(decision_log=log),
        )
        run(command="openssl genrsa 2048")
        assert (log.records()[-1].details or {})["layer"] == "2.77:shell_command"


class TestSettings:
    @pytest.mark.parametrize("value", ["allow", "Ask", "yes", True, 1, ""])
    def test_a_value_other_than_ask_or_deny_is_refused(self, value: Any) -> None:
        with pytest.raises(ValueError, match="quantum_vulnerable must be None, ask or deny"):
            ShellCommandPolicy(quantum_vulnerable=value)

    def test_canonical_carries_it_only_when_set(self) -> None:
        keys = {
            *("allow", "ask", "deny", "default", "command_args", "tools"),
            *("redirect_deny", "redirect_allow"),
        }
        assert set(ShellCommandPolicy().canonical()) == keys
        assert ShellCommandPolicy(quantum_vulnerable=None).canonical() == (
            ShellCommandPolicy().canonical()
        )
        assert ShellCommandPolicy(quantum_vulnerable="ask").canonical()[RULE] == "ask"
        assert ShellCommandPolicy(quantum_vulnerable="deny").canonical()[RULE] == "deny"

    def test_the_policy_digest_moves_only_when_it_is_set(self) -> None:
        def digest(shell: ShellCommandPolicy) -> str:
            return SecurityPolicy(shell_command_policy=shell)._compute_policy_digest()

        plain = digest(ShellCommandPolicy())
        assert digest(ShellCommandPolicy(quantum_vulnerable=None)) == plain
        asks, denies = digest(_policy("ask")), digest(_policy("deny"))
        assert len({plain, asks, denies, digest(_policy(None))}) == 4

    def test_it_is_compared_and_hashed(self) -> None:
        assert ShellCommandPolicy(quantum_vulnerable="ask") != ShellCommandPolicy()
        assert hash(ShellCommandPolicy(quantum_vulnerable="deny")) == hash(
            ShellCommandPolicy(quantum_vulnerable="deny")
        )


class TestThePreset:
    def test_the_keyword_passes_through(self) -> None:
        preset = shell_command_defaults(quantum_vulnerable="deny")
        shell = preset["shell_policy"]
        assert shell.quantum_vulnerable == "deny"
        assert preset["policy"].shell_command_policy is shell
        decision = shell.decide("ssh-keygen -t rsa")
        assert (decision.verdict, decision.rule) == ("deny", RULE)
        assert shell.decide("git status").verdict == "allow"

    def test_off_by_default(self) -> None:
        shell = shell_command_defaults()["shell_policy"]
        assert shell.quantum_vulnerable is None
        decision = shell.decide("ssh-keygen -t rsa")
        assert (decision.verdict, decision.rule) == ("ask", "default")

    def test_ask_in_the_preset(self) -> None:
        shell = shell_command_defaults(default="allow", quantum_vulnerable="ask")["shell_policy"]
        decision = shell.decide("openssl req -new -subj /CN=x -keyout k")
        assert (decision.verdict, decision.rule) == ("ask", RULE)

    def test_a_bad_value_is_refused(self) -> None:
        with pytest.raises(ValueError, match="quantum_vulnerable"):
            shell_command_defaults(quantum_vulnerable="maybe")  # type: ignore[arg-type]


class TestEveryOpenSSHHybrid:
    """The four post-quantum kex names ``ssh -Q kex`` lists on OpenSSH 10.5 pass."""

    @pytest.mark.parametrize(
        "kex",
        [
            "mlkem768x25519-sha256",
            "mlkem768nistp256-sha256",
            "sntrup761x25519-sha512",
            "sntrup761x25519-sha512@openssh.com",
        ],
    )
    def test_a_hybrid_first_is_not_a_downgrade(self, kex: str) -> None:
        policy = ShellCommandPolicy(allow=("ssh",), quantum_vulnerable="deny")
        assert (
            policy.decide(f"ssh -o KexAlgorithms={kex},curve25519-sha256 host").verdict == "allow"
        )

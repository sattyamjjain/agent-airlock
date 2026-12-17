# Client registries

The [Rust](../clients/rust.md), [.NET](../clients/dotnet.md) and [Java](../clients/java.md)
clients each have a publish workflow, and all three are on their registries since 0.18.2
(2026-12-10). The setup below was a one-time step per registry; each release now only pushes the
tags.

| Client | Registry | Package | Workflow | Tag | Credentials |
|---|---|---|---|---|---|
| Rust | crates.io | `agent-airlock-client` | `publish-crates.yml` | `clients/rust/vX.Y.Z` | trusted publishing (OIDC); the first version used a one-time token, since revoked, and the crate now refuses token publishes |
| .NET | nuget.org | `AgentAirlock.Client` | `publish-nuget.yml` | `clients/dotnet/vX.Y.Z` | trusted publishing (OIDC) |
| Java | Maven Central | `io.github.sattyamjjain:agent-airlock-client` | `publish-maven.yml` | `clients/java/vX.Y.Z` | a Central Portal user token and a GPG key |

## What each workflow does

1. Refuses a tag whose commit is not on `main`, and a tag that does not name the manifest's
   version (`Cargo.toml`'s `version`, the csproj's `<Version>`, the pom's `<version>`).
2. A `test` job installs agent-airlock from the checkout and runs the client's tests against a
   real `airlock serve`, with the same commands as the client's job in `ci.yml`, then builds
   what would be uploaded: `cargo publish --dry-run`, `dotnet pack`, or
   `mvn -P release -Dgpg.skip verify` (the sources and javadoc jars). `ci.yml` builds the same
   on every pull request.
3. A `publish` job runs only after `test` passes. Only that job may request an OIDC token
   (`id-token: write`, crates.io and nuget.org); the Maven job gets none. The workflow token is
   `contents: read`, and every action is pinned to a commit SHA.

A tag runs the workflow file of the commit it points at, so a client's first tag must be on a
`main` commit that already contains its workflow.

## crates.io (Rust)

crates.io [trusted publishing](https://crates.io/docs/trusted-publishing) gives the job a
short-lived token through `rust-lang/crates-io-auth-action`. It applies only to a crate that
already exists: the first version needs an API token. The workflow uses the
`CRATES_IO_FIRST_PUBLISH_TOKEN` secret when it is set, and OIDC when it is not.

1. Sign in at [crates.io](https://crates.io) with GitHub, as `sattyamjjain`. On
   [Account Settings](https://crates.io/settings/profile), add and verify an email address:
   crates.io refuses a publish from an account without a verified email.
2. Create a token at [New API Token](https://crates.io/settings/tokens/new):
    - Name: `agent-airlock first publish`
    - Expiration: `7 days`
    - Scopes: `publish-new` only
    - Crates: one pattern, `agent-airlock-client`
3. Store it as a repository secret (`gh` prompts for the value):
   `gh secret set CRATES_IO_FIRST_PUBLISH_TOKEN -R sattyamjjain/agent-airlock`
4. Push the tag `clients/rust/vX.Y.Z` (see [Tags](#tags)).
5. Once the crate is on crates.io, open its
   [new trusted publisher](https://crates.io/crates/agent-airlock-client/settings/new-trusted-publisher)
   form (crate page, Settings, Trusted Publishing) and enter:
    - Publisher: `GitHub`
    - Repository owner: `sattyamjjain`
    - Repository name: `agent-airlock`
    - Workflow filename: `publish-crates.yml`
    - Environment name (optional): leave it empty
6. Delete the secret (`gh secret delete CRATES_IO_FIRST_PUBLISH_TOKEN -R sattyamjjain/agent-airlock`)
   and revoke the token on [API Tokens](https://crates.io/settings/tokens). Every later version
   publishes through OIDC, with no stored token.

## nuget.org (.NET)

nuget.org [trusted publishing](https://learn.microsoft.com/en-us/nuget/nuget-org/trusted-publishing)
exchanges the job's OIDC token, through `NuGet/login`, for an API key that lasts one hour, so
no key is stored. The policy belongs to the nuget.org account that will own the package.

1. Sign in or register at [nuget.org](https://www.nuget.org) (it uses a Microsoft account).
   Note the account's username (its profile name, not the email address).
2. Click the username, choose **Trusted Publishing**, and add a policy:
    - Repository Owner: `sattyamjjain`
    - Repository: `agent-airlock`
    - Workflow File: `publish-nuget.yml` (the file name only)
    - Environment: leave it empty
    - Owner: your own account

    If the form shows scopes, allow publishing new packages and new versions, with the
    pattern `AgentAirlock.Client`.
3. Store the username as a repository secret:
   `gh secret set NUGET_USER -R sattyamjjain/agent-airlock`
4. Push the tag `clients/dotnet/vX.Y.Z` (see [Tags](#tags)). A policy shown as "temporarily
   active" lapses if nothing is published within 7 days (the window can be restarted), so push
   the tag inside it.

## Maven Central (Java)

Maven Central publishes through the
[Central Publisher Portal](https://central.sonatype.org/publish/publish-portal-maven/) with
`central-publishing-maven-plugin` and a Portal user token; it has no OIDC trusted publishing,
so the job reads four repository secrets. Central
[requires](https://central.sonatype.org/publish/requirements/) a sources jar, a javadoc jar,
POM metadata (name, description, url, licenses, developers, scm) and a GPG signature on every
file, whose public key is on a keyserver. The pom's `release` profile adds the jars and the
signatures (Bouncy Castle, reading the key from `MAVEN_GPG_KEY`, so the runner needs no `gpg`).
The job uploads with `autoPublish` and waits for Central to report the version published,
asking every 30 seconds for up to two hours (`waitMaxTime` 7200).

1. Sign in at [central.sonatype.com](https://central.sonatype.com) with **Sign in with
   GitHub**, as `sattyamjjain`. That
   [verifies the namespace](https://central.sonatype.org/register/namespace/)
   `io.github.sattyamjjain` automatically (only for the GitHub username used to sign up);
   check that **Namespaces** lists it as verified. An account made another way has to add
   and verify the namespace by hand on that page.
2. Generate a [user token](https://central.sonatype.org/publish/generate-portal-token/) at
   [central.sonatype.com/usertoken](https://central.sonatype.com/usertoken) (**Generate User
   Token**), and store its two halves:

    ```console
    $ gh secret set MAVEN_CENTRAL_USERNAME -R sattyamjjain/agent-airlock   # the token's username
    $ gh secret set MAVEN_CENTRAL_PASSWORD -R sattyamjjain/agent-airlock   # the token's password
    ```

3. Make a signing key, publish its public half to
   [a keyserver Central reads](https://central.sonatype.org/publish/requirements/gpg/), and
   store the private half and its passphrase (`FINGERPRINT` is the 40-character fingerprint
   the second command prints):

    ```console
    $ gpg --quick-generate-key "Sattyam Jain (agent-airlock releases)" rsa4096 sign 3y
    $ gpg --list-secret-keys --keyid-format long
    $ gpg --keyserver keyserver.ubuntu.com --send-keys FINGERPRINT
    $ gpg --armor --export-secret-keys FINGERPRINT | gh secret set MAVEN_GPG_KEY -R sattyamjjain/agent-airlock
    $ gh secret set MAVEN_GPG_PASSPHRASE -R sattyamjjain/agent-airlock
    ```

    The private key goes to GitHub through the pipe and is not written to a file. Keep a
    backup of it, and of a revocation certificate, offline.
4. Push the tag `clients/java/vX.Y.Z` (see [Tags](#tags)). The job publishes automatically and
   waits until Central reports the deployment published.

## Tags

`X.Y.Z` is the version the client's manifest names at the tagged commit; the workflow refuses
any other. For a first publish, tag a `main` commit that contains the workflow:

```console
$ git fetch origin main
$ git tag clients/rust/vX.Y.Z origin/main
$ git push origin clients/rust/vX.Y.Z
```

The same goes for `clients/dotnet/vX.Y.Z` and `clients/java/vX.Y.Z`. After that, each release
pushes the three tags on the release commit, beside `vX.Y.Z` and `clients/go/vX.Y.Z`, for every
registry whose setup is done (the release checklist in `scripts/CLAUDE.md`). Push each tag on
its own, one `git push` per tag: GitHub starts no workflow for tags when more than three are
pushed at once. A registry refuses a version it already has, so a tag is pushed once per
version. Each run is listed under
`gh run list --workflow publish-crates.yml -R sattyamjjain/agent-airlock` (or
`publish-nuget.yml`, `publish-maven.yml`).

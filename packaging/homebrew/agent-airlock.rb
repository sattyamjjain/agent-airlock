# Homebrew formula for a tap (docs/distribution/homebrew.md). It follows homebrew-core's
# Python application pattern (https://docs.brew.sh/Language-Specific-Formulae): a virtualenv
# under libexec with the console scripts linked into bin. agent-airlock's one core
# dependency, pydantic, comes from homebrew-core's bottled `pydantic` formula rather than a
# resource block, as homebrew-core's own pydantic consumers do (`depends_on "pydantic" =>
# :no_linkage` with `pypi_packages exclude_packages`), so pydantic-core is never compiled
# here. `brew update-python-resources` therefore generates no resource blocks for it.
class AgentAirlock < Formula
  include Language::Python::Virtualenv

  desc "Type-checker and contract layer for AI agent tool calls"
  homepage "https://github.com/sattyamjjain/agent-airlock"
  url "https://files.pythonhosted.org/packages/bc/58/3c3296b29be5d0abfee055da60680a0cf28cf225b6b2ee2a392ab32419e6/agent_airlock-0.19.0.tar.gz"
  sha256 "9485ee3bafd2c9bfd513ab7cb3acf1d3bea11f92a38c791e808b5ecb8080a1e7"
  license "Apache-2.0"

  depends_on "pydantic" => :no_linkage
  depends_on "python@3.15"

  pypi_packages exclude_packages: "pydantic"

  def install
    virtualenv_install_with_resources
  end

  test do
    version_check = "import agent_airlock; print(agent_airlock.__version__)"
    assert_equal version.to_s, shell_output("#{libexec}/bin/python -c '#{version_check}'").strip
    assert_match "scan-tools", shell_output("#{bin}/airlock --help")

    (testpath/"policy.toml").write <<~TOML
      schema_version = 1
      allowed_tools = ["read_record"]
      default_deny = true
    TOML
    assert_match "OK policy.toml", shell_output("#{bin}/airlock policy check policy.toml")
    (testpath/"broken.toml").write "schema_version = 1\nfreeze = 3\n"
    assert_match "FAIL broken.toml", shell_output("#{bin}/airlock policy check broken.toml", 1)
  end
end

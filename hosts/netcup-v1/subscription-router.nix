# Which subscription serves which work: the policy file of praxis.quota. The harness of the agent worker reads it.
# API keys never reach the programs, so nothing here can be billed by use.
{ programs, home }:
{
  governor = {
    billing_mode = "subscription_only";
    interactive_headroom_floor_pct = 20; # the last 20% of each window stay for the owner
    soft_spillover_threshold_pct = 30; # below this, a pool with more left goes first
    probe_cache_ttl_sec = 60;
    park_on_all_pools_at_floor = true;
    wake_margin_sec = 30;
    allowed_cloud_enclaves = [ "internal_eng" ];
    # Work that names no enclave. A graph over data that must stay here has to name one (metadata.harness.enclave).
    default_enclave = "internal_eng";
  };

  pools = {
    claude_max = {
      adapter = "claude_cli";
      binary = programs.claude;
      cred_dir = "${home}/claude"; # unused: the worker has the token of `claude setup-token`
      window_5h_turn_budget_est = 220; # only where Claude Code gives no figures; it learns from the limits it meets
      weekly_opus_share_cap_pct = 65;
      models = { deep = "opus"; fast = "sonnet"; };
    };
    ultra_gemini = {
      adapter = "agy_cli";
      binary = programs.antigravity;
      cred_dir = "${home}/antigravity";
      usage_group_key = "gemini";
      models = { deep = "gemini-4-neon-high"; balanced = "gemini-4-carbon-high"; fast = "gemini-helium-high"; };
    };
    ultra_partner = {
      adapter = "agy_cli";
      binary = programs.antigravity;
      cred_dir = "${home}/antigravity";
      usage_group_key = "3p";
      models = { deep = "claude-opus-5-5-high"; fast = "claude-sonnet-5-5-high"; };
    };
    # No service listens there yet, so this pool reports itself as unavailable and red enclaves are refused.
    local_llama = {
      adapter = "local_openai_socket";
      unix_socket = "/run/oikos/solvers/llama.sock";
      requires_heavy_flock = true;
      allowed_enclaves = [ "internal_eng" "personal_vault" "engagement_airgap" "pdk_nda_airgap" ];
    };
  };

  waterfalls = {
    swe_plan_spec = [ "claude_max:deep" "ultra_gemini:deep" "ultra_partner:deep" ];
    swe_implement = [ "ultra_gemini:fast" "claude_max:fast" "ultra_gemini:balanced" "ultra_partner:fast" ];
    swe_repair_compile = [ "ultra_gemini:fast" "claude_max:fast" ];
    basanos_p4_lane_a = [ "claude_max:deep" "ultra_partner:deep" ];
    basanos_p4_lane_b = [ "ultra_gemini:deep" "claude_max:fast" ];
    red_airgap_any = [ "local_llama:local" ];
  };
}

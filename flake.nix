{
  description = "Logos monero_wallet_backend — Monero wallet coordinator (registry, sync, balances, history, send orchestration).";

  inputs = {
    logos-module-builder.url = "github:logos-co/logos-module-builder";
    # Every dependency follows THIS module-builder: a skewed generated ABI segfaults in
    # provider init.
    monero_node_module = {
      url = "github:logos-co/logos-monero-node-module";
      inputs.logos-module-builder.follows = "logos-module-builder";
    };
    # marclawclaw's fork, branch automation: the password-free calls (revealTxKeyUnlocked, ...)
    # the automation path serves; see docs/automation.md.
    monero_wallet_core_module = {
      url = "github:marclawclaw/logos-monero-wallet-core-module/067d580f6f5d756e444e24e54f54fb9b65d26538";
      inputs.logos-module-builder.follows = "logos-module-builder";
      inputs.monero_node_module.follows = "monero_node_module";
    };
  };

  outputs = inputs@{ self, logos-module-builder, ... }:
    let
      nixpkgs = logos-module-builder.inputs.nixpkgs;
      systems = [ "aarch64-darwin" "x86_64-darwin" "aarch64-linux" "x86_64-linux" ];
      targets = systems ++ [ "x86_64-windows" ];
      forAllTargets = f: nixpkgs.lib.genAttrs targets f;
    in
    {
      packages = forAllTargets (system:
        (logos-module-builder.lib.mkLogosModule {
          src = ./.;
          configFile = ./metadata.json;
          flakeInputs = inputs;
        }).packages.${system});
    };
}

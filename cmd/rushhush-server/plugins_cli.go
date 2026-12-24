package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/rushhush/rushhush-server/internal/api"
	"github.com/rushhush/rushhush-server/internal/config"
	"github.com/rushhush/rushhush-server/internal/pluginhost"
)

const pluginsCLIUsage = `usage: rushhush-server plugins [-config <path>] <list|install|enable|disable|remove> [args]
  list                                            list installed server wasm plugins
  install [-registry <url>] <file|id[@version]>   install from local .rhplugin or registry
  enable <id>                                     enable and persist plugin
  disable <id>                                    disable and persist plugin
  remove <id>                                     uninstall plugin and remove its files`

func runPluginsCLI(cfgPath string, args []string) error {
	return runPluginsCLIWithIO(cfgPath, args, os.Stdout, os.Stderr)
}

func runPluginsCLIWithIO(defaultCfgPath string, args []string, stdout, stderr io.Writer) error {
	globalFS := flag.NewFlagSet("plugins", flag.ContinueOnError)
	globalFS.SetOutput(stderr)
	cfgPath := globalFS.String("config", defaultCfgPath, "path to config.yaml")
	if err := globalFS.Parse(args); err != nil {
		return err
	}
	rest := globalFS.Args()
	if len(rest) == 0 {
		return fmt.Errorf("%s", pluginsCLIUsage)
	}
	sub := rest[0]
	subArgs := rest[1:]

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	switch sub {
	case "list":
		fs := flag.NewFlagSet("plugins list", flag.ContinueOnError)
		fs.SetOutput(stderr)
		subCfg := fs.String("config", *cfgPath, "path to config.yaml")
		if err := fs.Parse(subArgs); err != nil {
			return err
		}
		cfg, _, err := config.LoadOrInit(*subCfg)
		if err != nil {
			return err
		}
		host, _, err := buildPluginHost(cfg, nil)
		if err != nil {
			return err
		}
		defer host.Close(ctx)
		if err := host.LoadInstalled(ctx); err != nil {
			return err
		}
		list := host.List()
		if len(list) == 0 {
			fmt.Fprintln(stdout, "No server wasm plugins installed.")
			return nil
		}
		tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tVERSION\tSTATE\tENABLED\tSIGNATURE\tKEY_ID\tERROR")
		for _, p := range list {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%v\t%s\t%s\t%s\n",
				p.ID, p.Version, p.State, p.Enabled,
				dash(p.SignatureStatus), dash(p.KeyID), dash(p.LastError))
		}
		return tw.Flush()

	case "install":
		fs := flag.NewFlagSet("plugins install", flag.ContinueOnError)
		fs.SetOutput(stderr)
		subCfg := fs.String("config", *cfgPath, "path to config.yaml")
		registryFlag := fs.String("registry", "", "override plugin registry index.json URL")
		if err := fs.Parse(subArgs); err != nil {
			return err
		}
		if fs.NArg() != 1 {
			return fmt.Errorf("usage: rushhush-server plugins install [-config <path>] [-registry <url>] <local.rhplugin | plugin-id[@version]>")
		}
		target := strings.TrimSpace(fs.Arg(0))
		if target == "" {
			return fmt.Errorf("plugin file path or id is required")
		}
		cfg, _, err := config.LoadOrInit(*subCfg)
		if err != nil {
			return err
		}
		host, revoked, err := buildPluginHost(cfg, nil)
		if err != nil {
			return err
		}
		defer host.Close(ctx)
		if err := host.LoadInstalled(ctx); err != nil {
			return err
		}

		var info pluginhost.Info
		if isLocalPluginRef(target) {
			info, err = host.InstallFile(ctx, target)
			if err != nil {
				return err
			}
		} else {
			pluginID, ver, parseErr := parsePluginRef(target)
			if parseErr != nil {
				return parseErr
			}
			regURL := strings.TrimSpace(*registryFlag)
			if regURL == "" {
				normPlugins, nErr := cfg.Plugins.Normalize()
				if nErr != nil {
					return nErr
				}
				regURL = normPlugins.RegistryURL
			}
			dl, dlErr := api.DownloadPluginFromRegistry(ctx, regURL, pluginID, ver, revoked)
			if dlErr != nil {
				return dlErr
			}
			var perms []string
			if dl.Entry.Permissions != nil {
				perms = append([]string(nil), dl.Entry.Permissions...)
			}
			info, err = host.InstallFromRegistry(ctx, dl.Data, pluginhost.IndexEntry{
				ID:          dl.Entry.ID,
				Version:     dl.Entry.Version,
				APIVersion:  dl.Entry.APIVersion,
				Kind:        dl.Entry.Kind,
				Platforms:   append([]string(nil), dl.Entry.Platforms...),
				Permissions: perms,
				KeyID:       dl.Entry.KeyID,
				SHA256:      dl.Entry.SHA256,
				Size:        dl.Entry.Size,
			})
			if err != nil {
				return err
			}
		}
		fmt.Fprintf(stdout, "Installed %s@%s (signature=%s, keyId=%s, enabled=%v, state=%s)\n",
			info.ID, info.Version, dash(info.SignatureStatus), dash(info.KeyID), info.Enabled, info.State)
		if !cfg.WasmPlugins.Enabled {
			fmt.Fprintln(stdout, "Note: wasm_plugins.enabled is false in config.yaml; enable it to load plugins when the server runs.")
		}
		return nil

	case "enable", "disable", "remove":
		fs := flag.NewFlagSet("plugins "+sub, flag.ContinueOnError)
		fs.SetOutput(stderr)
		subCfg := fs.String("config", *cfgPath, "path to config.yaml")
		if err := fs.Parse(subArgs); err != nil {
			return err
		}
		if fs.NArg() != 1 {
			return fmt.Errorf("usage: rushhush-server plugins %s [-config <path>] <id>", sub)
		}
		id := strings.TrimSpace(fs.Arg(0))
		cfg, _, err := config.LoadOrInit(*subCfg)
		if err != nil {
			return err
		}
		host, _, err := buildPluginHost(cfg, nil)
		if err != nil {
			return err
		}
		defer host.Close(ctx)
		if err := host.LoadInstalled(ctx); err != nil {
			return err
		}
		switch sub {
		case "enable":
			if err := host.Enable(ctx, id); err != nil {
				return err
			}
			fmt.Fprintf(stdout, "Enabled %s\n", id)
		case "disable":
			if err := host.Disable(ctx, id); err != nil {
				return err
			}
			fmt.Fprintf(stdout, "Disabled %s\n", id)
		case "remove":
			if err := host.Uninstall(ctx, id); err != nil {
				return err
			}
			fmt.Fprintf(stdout, "Removed %s\n", id)
		}
		return nil

	default:
		return fmt.Errorf("unknown plugins subcommand %q\n%s", sub, pluginsCLIUsage)
	}
}

func isLocalPluginRef(target string) bool {
	if strings.HasSuffix(strings.ToLower(target), ".rhplugin") {
		return true
	}
	if strings.ContainsAny(target, `/\`) {
		return true
	}
	if st, err := os.Stat(target); err == nil && !st.IsDir() {
		return true
	}
	return false
}

func parsePluginRef(target string) (id, version string, err error) {
	if strings.Contains(target, "@") {
		id, version, _ = strings.Cut(target, "@")
		id = strings.TrimSpace(id)
		version = strings.TrimSpace(version)
		if id == "" || version == "" || strings.Contains(version, "@") {
			return "", "", fmt.Errorf("invalid plugin reference %q (expected <id> or <id>@<version>)", target)
		}
		return id, version, nil
	}
	return strings.TrimSpace(target), "", nil
}

# AI analysis with opencode

The **AI analysis** panel of a capture is written by the external `opencode` program. An admin saves the opencode configuration and the default model under **Settings → AI**. For each request the application runs, in the background:

```
opencode run -m <model> <prompt>
```

The answer is kept, encrypted, next to the capture.

## Where the application finds opencode

Set these for Tomcat, for example in `$CATALINA_BASE/bin/setenv.sh`, and restart Tomcat:

| Variable | Meaning |
|---|---|
| `PCAP_ANALYZER_OPENCODE` | Full path of the opencode program. Without it the `PATH` and `~/.local/bin` are searched. |
| `OPENCODE_CONFIG` | opencode's own setting: a shared configuration file, such as `/srv/opencode/opencode.json`. Every opencode run started by Tomcat reads it. A good place for the provider (LLM endpoint and key), so it is managed in one place. |

```bash
export PCAP_ANALYZER_OPENCODE=/srv/opencode/bin/opencode
export OPENCODE_CONFIG=/srv/opencode/opencode.json
export LLM_API_KEY=...   # when the configuration says {env:LLM_API_KEY}
```

The program, the configuration file and their folders must be readable by the user Tomcat runs as, and the program executable. Provider logins made with `opencode auth login` are kept in that user's `~/.local/share/opencode/auth.json`; set `XDG_DATA_HOME` in `setenv.sh` to use another folder.

## Which configuration wins

opencode merges its settings in this order, the first one winning where they overlap:

1. `OPENCODE_CONFIG_CONTENT`: the configuration saved under **Settings → AI**, which the application passes on every run
2. the file named by `OPENCODE_CONFIG`
3. `~/.config/opencode/` of the Tomcat user

Keys missing from a higher level come from a lower one. So a provider that is not in the application's configuration can come from the `OPENCODE_CONFIG` file.

## The model name

The model is `<provider-id>/<model-id>`, and the provider id must be a key of the `provider` map in the configuration. When the provider is defined as `"corp"`, the model is `corp/<model-id>`; any other prefix cannot be resolved, and no request reaches the LLM.

When the configuration saved under **Settings → AI** has a `provider` map, saving checks this and names the provider ids that are defined. When the providers come only from the `OPENCODE_CONFIG` file, there is nothing to check against.

## Example

A configuration without keys: [`opencode.example.json`](opencode.example.json). The same shape can be pasted under **Settings → AI**; its `model` is replaced by the model chosen in the form.

## When the model gives no answer

- The panel says **The model gave no answer.** Admins also see **What opencode said**: opencode's own error, such as an unknown provider, an unreachable endpoint or a wrong key. It is shown only to admins, since it may name internal hosts.
- **Settings → AI** shows the opencode version and the models it offers with the saved configuration. Pick the model from that list.
- When the host cannot reach `models.dev` or `registry.npmjs.org`, give the whole provider in the configuration: `npm`, `options.baseURL`, `options.headers` and `models`.

# Noctua Doctor — edição privada
Versão 0.4.0 — licença MIT | Desenvolvido para Alana / NoctuaCoder

**O objetivo:** descobrir problemas de configuração de servidores MCP sem precisar
abrir cada aplicativo ou revelar chaves de API.

## Teste no CachyOS (sem instalar)

Execute `python3 dist/noctua-doctor.pyz --version` e
`python3 dist/noctua-doctor.pyz examples/demo.json`. O arquivo contém o programa
e precisa apenas de Python 3.11 ou superior.

## Instalação opcional e offline

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --no-index --no-deps dist/noctua_doctor-0.4.0-py3-none-any.whl
noctua-doctor --version
```

Nada é instalado no sistema global; o pacote não está publicado.

## Teste direto do código

1. Extraia o ZIP em qualquer pasta sua.
2. Abra o terminal dentro da pasta extraída.
3. Rode:
   ```bash
   python3 -m noctua_doctor examples/demo.json
   ```
4. Para analisar um arquivo seu, troque o exemplo pelo caminho do arquivo.
   Para exportar um relatório sanitizado:
   ```bash
   python3 -m noctua_doctor /caminho/para/mcp.json --json > doctor-report.json
   ```
5. Opcionalmente, `--probe-local` verifica se uma porta de loopback aceita uma
   conexão TCP. Nenhum pedido HTTP/MCP é enviado e endereços remotos são ignorados.
6. Novo: para verificar a negociação MCP de um serviço HTTP local e confiável
   que você controla, use:
   ```bash
   python3 -m noctua_doctor /caminho/para/mcp.json --probe-local --probe-mcp-local
   ```
   O primeiro sinal indica a porta aberta; o segundo indica a inicialização MCP.
   Sem essas opções, a ferramenta não faz conexões.

Precisa de Python 3.11 ou mais recente. Não precisa baixar pacotes, pagar API ou
instalar a ferramenta globalmente. No exemplo, os erros e alertas são intencionais.

## O que a ferramenta faz
- Lê JSON (formatos mcpServers e servers) ou TOML (mcp_servers).
- Verifica a estrutura, executáveis, caminhos, tipos e referências de ambiente.
- Alerta sobre possíveis credenciais literais e endpoints inseguros.
- Produz relatório textual ou JSON sem repetir nomes, comandos, URLs, caminhos
  ou valores de chaves do arquivo analisado.
- Opcionalmente verifica portas locais, sem iniciar qualquer servidor.

**Novo teste MCP:** verifica a versão 2025-11-25 e a confirmação de inicialização
em HTTP JSON ou resposta SSE ao POST, somente em loopback (127.0.0.1, ::1 ou localhost). Não envia
credenciais, não segue redirecionamentos, não usa proxy e não chama ferramentas.
Ignora configurações reconhecidas de autenticação, HTTPS e SSE legado.
A v0.3 interpreta eventos SSE completos na resposta Streamable HTTP, incluindo
fragmentação em chunks, comentários e dados em várias linhas. Limites: 64 KiB
de corpo, 16 KiB por linha, 64 blocos significativos e 1.024 chunks. Não reconecta,
não segue eventos de endpoint nem atende pedidos do servidor. Um stream
incompleto é inconclusivo. Máximo de dez sondagens, um segundo por alvo. A conexão
pode criar uma sessão ou registro do servidor, portanto use apenas serviços
confiáveis que você controla. Não exclui sessões explicitamente.

**Não é um teste de ponta a ponta nem um scanner completo de segredos.**
Inicialização confirmada não prova o funcionamento de ferramentas ou a segurança
do serviço. Um resultado inconclusivo também não significa necessariamente erro.

A ferramenta não alterou nenhuma configuração real da Alana. O teste desta
versão ocorreu somente com arquivos fictícios, no ambiente de desenvolvimento.
A próxima etapa é você testar um arquivo real no seu próprio computador;
o relatório não precisa ser enviado a ninguém.

## Testes
```bash
python3 -m unittest discover -s tests -v
```

Resultado desta versão: 76 testes aprovados em Python 3.12.16 e 3.13.5 no Linux (71 anteriores e 5 de empacotamento/demo). Inclui CLI com stream ainda aberto, desconexão retomável sem reconexão, erros HTTP distintos, UTF-8 fragmentado, sessão inválida e tempo limite. A demonstração compara dois
servidores HTTP fictícios em loopback. Um tem inicialização MCP e outro não.
Nenhuma API paga; nenhuma configuração real alterada. O fallback foi testado com recusa IPv4 simulada e handshake real em IPv6 local.

Para ver a comparação reproduzível, execute `python3 scripts/demo.py`. A matriz proposta de CI inclui Python 3.11–3.14 em Linux, macOS e Windows, mas não foi executada no GitHub. A compatibilidade com os outros sistemas ainda precisa ser comprovada.

O código e os exemplos permanecem privados. A licença de distribuição ainda precisa ser escolhida. Nada foi publicado no GitHub.
Créditos: Dorota — CLI, integração, suporte SSE e validação; Nico/Codex — módulo MCP original e testes isolados. Anti — parecer técnico de desenho e testes; Dorota integrou e verificou as recomendações selecionadas. Veja REVIEW-ANTI.md.

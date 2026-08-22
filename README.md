# Basilisko

Ferramenta de *red team awareness* — varre uma rede autorizada, identifica exposições comuns (portas sensíveis, credenciais padrão, cabeçalhos web frágeis, compartilhamentos SMB) e correlaciona os achados em vetores de ataque, gerando um relatório.

> ⚠️ **Uso exclusivo em ambientes com autorização formal.** O uso não autorizado configura crime pela Lei 12.737/2012 (Brasil). A ferramenta exige um operador responsável identificado e confirmação de autorização antes de executar, e traz um *kill switch* para parada imediata.

---

## Como funciona

```
main.py
 ├─ agent/
 │   ├─ authorization.py   exige confirmação de autorização (bloqueia sem ela)
 │   ├─ killswitch.py      para na hora se o diretório de stop existir
 │   ├─ llm_analyst.py     análise dos achados via LLM
 │   └─ reporter.py        gera o relatório final
 ├─ tools/
 │   ├─ port_scanner.py    varredura de portas
 │   ├─ default_creds.py   teste de credenciais padrão
 │   ├─ web_scanner.py     inspeção de cabeçalhos/exposições web
 │   ├─ smb_scanner.py     varredura de compartilhamentos SMB
 │   ├─ host_classifier.py classifica o tipo de host
 │   └─ correlator.py      correlaciona achados em vetores de ataque
 └─ models/finding.py      modelo normalizado de achado
```

O fluxo: autorização → varredura por alvo → normalização dos achados → classificação do host → correlação → relatório. Cada execução gera log com timestamp em `logs/`.

### Kill switch

Criar o diretório abaixo interrompe a execução imediatamente:
- Windows: `C:\BASILISKO_STOP`
- Linux: `/BASILISKO_STOP`

---

## Uso

```bash
python main.py 192.168.1.0/24 --operator "Nome do Operador"
python main.py 10.0.0.5 10.0.0.6 --operator "Nome" --ports 22,80,443,445
```

`--operator` é obrigatório (responsável pela execução). Os alvos aceitam IPs ou ranges CIDR.

---

## Stack

Python · scan de rede/portas · SMB · análise de findings via LLM

## Contexto

Projeto de estudo em segurança ofensiva — foco em conscientização e no fluxo autorizado (identificação do operador, kill switch, trilha de log), não em evasão ou exploração.

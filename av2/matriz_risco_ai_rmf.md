# Matriz de risco do projeto pelo NIST AI RMF — Aula 12

**Disciplina:** IA para Cibersegurança · CESAR School · 2026.2 · **Aluno:** Rafael Holder (individual)
**Sistema analisado:** o **detector de malware** que evoluí na AV1 (`notebooks/aula5_modelagem_detector_malware_uci_splunk.ipynb`, Random Forest sobre features estáticas de PE, exportado como comando do Splunk) e, como alvo secundário, o **classificador de imagens** da Aula 2 (`models/modelo_aula2.h5`), atacado na Aula 10.
**Referência:** NIST AI RMF 1.0 (funções Govern, Map, Measure, Manage) · NIST AI 100-2 (taxonomia de ataques) · MITRE ATLAS · OWASP ML Top 10.

---

## 1. O sistema e o uso pretendido

O detector recebe as features estáticas de um executável Windows e devolve uma probabilidade de malware; acima do limiar (0,46 no Colab, 0,37 na minha execução local) o arquivo é marcado como malicioso. No cenário da Aula 5 ele roda **dentro do Splunk**, como apoio à triagem do SOC: o analista vê o score e decide. **Uso pretendido:** priorizar a fila de análise. **Uso indevido que a matriz precisa prevenir:** o veredito virar bloqueio automático sem revisão.

O que eu já sei sobre ele, por medição (AV1 e assíncronas), e que alimenta a matriz:

| Fato medido | Onde | Consequência para o risco |
|---|---|---|
| Teste limpo: recall malware 0,963, recall benigno 0,832, ROC-AUC 0,973, PR-AUC 0,997 | AV1, tabela antes × depois | Métrica alta **em dado limpo e da mesma coleta** |
| 18 das 28 features (entropia, imports, `number_of_sections`) têm só **2 células ≠ 0 em ~112 mil**: dado ausente mascarado como zero; importância 0,000 | auditoria no notebook | O modelo decide **só por tamanhos e layout** do arquivo |
| Sem as 5 features de layout que denunciam a fonte, o recall de benigno cai de **0,832 para 0,588** (Alt. 1b) | AV1 | Parte do desempenho é reconhecer **a "cara" da coleta**, não comportamento malicioso |
| Treino em VxHeaven / teste em VirusTotal: recall de malware **0,963 → 0,606**, ROC-AUC **0,973 → 0,871**, FN 42 → 1.163 (Alt. 2) | AV1 | Não generaliza para malware de outra fonte |
| Base de 2018 (VirusTotal) e mais antiga (VxHeaven), benignos do Windows 7/8; 90,5 % malware; só 595 benignos | AV1, limitações | Deriva de conceito garantida em produção; cada FP pesa muito |
| Limiar mudou de 0,46 (Colab) para 0,37 (local, scikit-learn 1.9.1) com o mesmo código e seed | AV1, limitações | O comportamento depende da versão da biblioteca |
| Ataques mais viáveis: **caixa-preta por mutação funcional** (anexar bytes, padding, empacotar, RL do gym-malware), porque atingem exatamente `filesize` (importância 0,170) e os campos de estrutura | assíncrona "Ataques adversariais" (ATLAS AML.CS0003, AML.T0015; OWASP ML01; Anderson et al. 2018) | Evasão barata e sem quebrar o executável |
| Modelo de imagens: acurácia **100 % → 9 %** (FGSM) e **→ 0 %** (PGD) com ε = 0,01, ~1 nível de 8 bits | Aula 10 | Acurácia em dado limpo não diz nada sobre robustez |

---

## 2. Método

Segui as quatro funções do AI RMF 1.0. **Govern** define quem responde pelo quê e as regras que valem para todo o ciclo; **Map** levanta contexto, atores, ativos e fontes de risco; **Measure** mede os riscos com as métricas que eu tenho (e diz quais faltam); **Manage** decide o tratamento, a prioridade e o risco residual. Risco = **Probabilidade × Impacto**, cada um de 1 a 3 (1–9), como na disciplina. Impacto avaliado sobre o **SOC** (falso negativo = malware passa; falso positivo = fadiga de alertas) e sobre a **confiança no sistema**.

---

## 3. GOVERN — políticas, papéis e limites

| Item | Como está / como fica |
|---|---|
| Responsável | Eu, como único desenvolvedor (trabalho individual). Em produção real: dono do modelo no time de detecção, com o SOC como cliente interno |
| Finalidade e limite de atuação | **Apoio à triagem, nunca bloqueio automático.** O veredito ordena a fila; quem decide é o analista. Qualquer uso que remova o humano reabre esta matriz |
| Critério de aceitação | Limiar escolhido **só na validação** (regra: recall de malware ≥ 95 % com maior precisão); o teste só reporta. Nenhuma decisão olha o teste |
| Controle de mudança | Notebook versionado no GitHub; `RANDOM_SEED = 42`; mesmos hiperparâmetros entre experimentos; toda alteração vem com célula de texto explicando o quê e o porquê; células originais nunca são editadas (o "antes" fica reproduzível) |
| Transparência das limitações | Base antiga, viés de origem e features zeradas documentados no relatório da AV1 e aqui — quem usar o modelo precisa ler isso antes |
| Dados | Base pública (UCI 541, CC BY 4.0), sem dado pessoal. Em retreino com amostras do SOC, hashes e metadados de arquivos de clientes passam a ser dado confidencial: definir retenção e acesso antes de retreinar |
| Uso de IA na produção do trabalho | Declarado em toda entrega (PO-CESAR-021), separado da IA **no** sistema |

---

## 4. MAP — contexto, ativos e fontes de risco

**Atores:** analista do SOC (usuário), engenheiro do modelo (eu), fornecedor de base e de rótulos (UCI, VirusTotal), **atacante** com acesso de caixa-preta (submete arquivos e vê o veredito — ou o score, no comando do Splunk) e, no pior caso, com o artefato `.pkl`.

**Ativos:** dataset de treino e seus rótulos · pipeline de features (28 → na prática 10 úteis) · modelo treinado (`.pkl`) e **limiar** · comando/app do Splunk que expõe o score · métricas e relatórios · modelo de imagens `.h5` (secundário).

**Fronteiras de confiança:** (1) arquivo submetido → extração de features (entrada controlada pelo atacante); (2) features → modelo (artefato e versão da biblioteca); (3) modelo → Splunk → analista (o que é exposto: score ou só veredito); (4) feedback do SOC → retreino (porta de envenenamento).

**Fontes de risco** (NIST AI 100-2 / ATLAS / OWASP ML):

| Categoria | Fonte concreta neste projeto | Referência |
|---|---|---|
| Evasão | Mutação funcional do PE (append, padding, nova seção, UPX); manipulação dos campos de estrutura; evasão ótima de árvores se o `.pkl` vazar | ATLAS AML.T0015 / AML.CS0003 · OWASP ML01 · Kantchelian 2016 · Anderson 2018 |
| Envenenamento | Retreino com rótulos do SOC ou do VirusTotal manipulados (inversão de rótulo, *backdoor* por padrão de tamanho) | ATLAS AML.T0020 · OWASP ML02 |
| Vazamento de informação pelo modelo | Score exposto permite sondar o limiar e as features que pesam | ATLAS AML.T0024 |
| Cadeia de suprimento | `pickle` executa código ao carregar; versão do scikit-learn muda o limiar; base de terceiros sem curadoria | ATLAS AML.T0010 · OWASP ML06 |
| Qualidade e representatividade dos dados | Features ausentes como zero; viés de origem; base de 2018; 90,5 % malware | AI RMF (*validity, reliability*) |
| Uso indevido / excesso de confiança | Veredito tratado como bloqueio; fadiga de alertas por FP | AI RMF (*accountability, human oversight*) |
| Robustez (secundário) | Perturbações imperceptíveis no modelo de imagens | NIST AI 100-2 (evasão caixa-branca) |

---

## 5. MEASURE — a matriz de risco

| ID | Risco | P | I | **Risco** | Evidência medida |
|---|---|---|---|---|---|
| **R01** | **Evasão caixa-preta por mutação funcional** do PE (append/padding/empacotar) gera falso negativo em escala | 3 | 3 | **9** | Modelo decide só por estrutura; `filesize` é a 3ª feature (0,170); ataques 1 e 4 da assíncrona são caixa-preta e mantêm o executável funcional |
| **R02** | **Viés de origem**: o modelo reconhece a coleta, não o malware; não generaliza para outra fonte | 3 | 3 | **9** | Alt. 1b: recall benigno 0,832 → 0,588 sem features de layout; Alt. 2: recall malware 0,963 → 0,606, FN 42 → 1.163 |
| **R03** | **Score de probabilidade exposto** no Splunk vira oráculo para ajustar a mutação até cruzar o limiar | 3 | 2 | **6** | Comando da Aula 5 devolve a probabilidade; limiar fixo e conhecido |
| **R04** | **Deriva de conceito**: base de 2018/VxHeaven com benignos de Win 7/8 não representa ameaças atuais | 3 | 2 | **6** | Limitação documentada na AV1; impacto 2 porque o uso é triagem com humano |
| **R05** | **Dado ausente mascarado como zero** em 18 features: o pipeline aceita silenciosamente entrada inválida | 3 | 2 | **6** | 2 células ≠ 0 em ~112 mil; `errors='coerce'` sem NaN |
| **R06** | **Envenenamento no retreino** com feedback do SOC/VirusTotal (inversão de rótulo, *backdoor* por tamanho) | 2 | 3 | **6** | Nenhuma validação de rótulo no pipeline; features de tamanho são fáceis de carimbar |
| **R07** | **Cadeia de suprimento do artefato**: `pickle` carregado pelo Splunk executa código; versão da biblioteca muda o comportamento | 2 | 3 | **6** | Limiar 0,46 (Colab) vs 0,37 (local) com o mesmo código |
| **R08** | **Excesso de confiança / automação**: SOC trata o veredito como bloqueio; FP viram fadiga de alertas | 2 | 3 | **6** | Recall benigno 0,83 → ~17 % dos benignos viram alerta; só 595 benignos na base |
| **R09** | **Modelo de imagens (secundário)**: perturbação de ~1 nível de 8 bits zera a acurácia | 3 | 2 | **6** | Aula 10: 100 % → 9 % (FGSM) e 0 % (PGD) em ε = 0,01 |
| **R10** | **Métricas infladas** pelo desbalanceamento (90,5 % malware) e pelo split aleatório com vazamento entre variantes | 2 | 2 | **4** | PR-AUC 0,905 nas famílias zeradas = proporção da classe; Alt. 2 mostra a queda sem vazamento |
| **R11** | **Baixa explicabilidade do veredito** para o analista (só um número) | 2 | 2 | **4** | Importâncias existem no RF, mas não chegam ao Splunk |
| **R12** | **Vazamento do artefato `.pkl`** habilita evasão ótima de caixa-branca | 1 | 3 | **3** | Kantchelian 2016 precisa das árvores; só se o app do Splunk vazar |

**Métricas que já tenho:** recall por classe, FN/FP, PR-AUC e ROC-AUC no teste; ablação por família; split por procedência; curva acurácia × ε (imagens).
**Métricas que faltam e que o AI RMF pede para *Measure* ser honesto:** taxa de evasão sob um conjunto de mutações funcionais (append de N bytes, padding de seção, UPX) — é o teste direto de R01; desempenho por família/hash (R02, R10); taxa de FP em benignos de outra origem (R02, R08); monitoramento de deriva da distribuição de `filesize` e dos cabeçalhos em produção (R04); número de consultas por arquivo/origem (R03).

---

## 6. MANAGE — tratamento, prioridade e risco residual

| Risco | Tratamento | Ação concreta | Quando | Residual |
|---|---|---|---|---|
| **R01** 9 | Mitigar | (a) Avaliar o modelo contra mutações funcionais no notebook (append, padding, UPX) e reportar a taxa de evasão; (b) **retreino adversarial** com as amostras evasivas (defesa de Kantchelian e Anderson); (c) features menos manipuláveis quando a base permitir (conteúdo, imports reais, entropia medida) | Aula 11 / Etapa 2 | Médio: mutação sempre existe; o objetivo é encarecer |
| **R02** 9 | Mitigar + aceitar parte | Avaliar **sempre** com split por procedência e por família; remover features de layout que só marcam a coleta (Alt. 1b) e reportar a perda com honestidade; buscar benignos de mais de uma origem | já feito na AV1 (medição); retreino na Etapa 2 | Alto enquanto a base for esta: declarado |
| **R03** 6 | Mitigar | **Expor só o veredito** no comando do Splunk (score fica no log interno); limitar consultas por arquivo/origem e alertar sondagem repetida | Etapa 2 | Baixo |
| **R04** 6 | Mitigar | Monitorar deriva das features em produção; retreino periódico com curadoria; declarar a data da base no veredito | plano | Médio |
| **R05** 6 | Mitigar | Validação de entrada: feature obrigatória zerada → **rejeita ou marca "entrada incompleta"**, nunca classifica em silêncio; checar coerência entre campos declarados e arquivo real (OWASP ML01) | Etapa 2 | Baixo |
| **R06** 6 | Mitigar | Retreino só com rótulos revisados; comparar distribuição do novo lote com a base; manter conjunto de validação limpo e congelado (*gold set*) para detectar queda após retreino | antes de qualquer retreino | Médio |
| **R07** 6 | Mitigar | Substituir `pickle` por formato sem execução (ONNX ou `skops`); fixar versões (`requirements.txt`), registrar hash do artefato e a versão no veredito | Etapa 2 | Baixo |
| **R08** 6 | Mitigar (governança) | Política escrita: veredito **ordena a fila**, não bloqueia; limiar calibrado com o SOC pela carga de FP aceitável; explicação por importância junto do veredito (R11) | Govern | Baixo |
| **R09** 6 | Mitigar | Quantização/compressão da entrada (elimina ε < 0,008), treino adversarial com PGD, não expor probabilidade, humano nas decisões de maior impacto | Aula 11 | Médio: PGD adaptativo supera defesas simples |
| **R10** 4 | Aceitar com controle | Reportar PR-AUC/ROC-AUC por procedência e nunca só a acurácia; manter a Alt. 2 como protocolo | feito | Baixo |
| **R11** 4 | Mitigar | Devolver as 3 features que mais pesaram naquele veredito | Etapa 2 | Baixo |
| **R12** 3 | Aceitar | Artefato fora de repositório público; se vazar, retreinar (muda as árvores) | — | Baixo |

**Prioridade:** R01 e R02 primeiro, porque são os riscos 9 e porque a mitigação dos dois é a mesma frente (retreino adversarial + avaliação por procedência). R03, R05 e R07 em seguida: são baratos e fecham o canal de sondagem, a entrada silenciosa e a execução de código no carregamento.

**Quando o sistema erra:** falso negativo confirmado → a amostra entra no *gold set* e no próximo retreino adversarial, e o SOC é avisado de que a família passou; falso positivo em massa → limiar revisto **na validação**, nunca no teste, com registro da mudança.

**Critério de desligamento:** se, após retreino adversarial, a taxa de evasão sob mutações funcionais continuar acima do que o SOC aceita, o modelo volta a ser só um **enriquecimento informativo** no Splunk, sem participar da priorização.

---

## 7. Síntese para a arguição

O detector tem métrica alta no teste limpo e três fraquezas que eu mesmo medi: decide só por **tamanhos e layout** (18 features vêm zeradas), **aprendeu a coleta** em vez do malware (recall de malware cai de 0,96 para 0,61 ao trocar a fonte) e é **barato de evadir** por mutação funcional, mais ainda porque expõe o score. Pelo AI RMF, isso vira: *Govern* — apoio à triagem, humano decide, mudança controlada; *Map* — atacante caixa-preta e pipeline de retreino como fronteiras críticas; *Measure* — a matriz acima, com R01 e R02 em 9; *Manage* — retreino adversarial e avaliação por procedência primeiro, depois só veredito exposto, validação de entrada e artefato sem `pickle`. O que não dá para mitigar com esta base (origem e idade) fica **declarado como residual**, não escondido.

## Uso de IA

Declaro que utilizei a ferramenta Claude Code na etapa de redação e organização desta matriz (estruturação pelas funções do AI RMF e revisão de texto), para apoio técnico e de escrita, em conformidade com o Catálogo de IA do CESAR. Todos os números citados vêm das minhas execuções da AV1 e da Aula 10 e das leituras da atividade assíncrona; nenhum dado sensível foi inserido e assumo responsabilidade integral pelo conteúdo final.

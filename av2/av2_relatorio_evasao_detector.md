# AV2 — IA para Cibersegurança · Relatório de ataque de evasão

## Identificação

- **Aluno:** Rafael Holder (trabalho individual).
- **Modelo da AV1 (o alvo):** o detector de malware da aula 5 — um **Random Forest** (250 árvores, `min_samples_leaf=2`, `class_weight='balanced'`, seed 42) que classifica executáveis Windows (PE) como benignos ou malware a partir de **28 features estáticas** (estrutura do arquivo, entropia de seções e imports de API). O modelo devolve uma probabilidade; acima do limiar, o arquivo é marcado como malware.
- **O que detecta:** malware em formato PE. **Base:** UCI 541 (6.248 amostras, 90,5% malware), com benignos de *Program Files* do Windows 7/8 e malware de VxHeaven e VirusTotal (2018). Divisão 60/20/20 estratificada, seed 42 (3.748 treino / 1.250 validação / 1.250 teste). O limiar **0,37** foi escolhido só na validação pela regra da aula: recall ≥ 95% com a maior precisão.
- **Código:** `notebooks/av2_ataque_evasao_detector_malware.ipynb` (reproduz o modelo e roda todos os experimentos deste relatório). O notebook foi executado do início ao fim e todas as saídas e figuras deste relatório vêm dessa execução. O baseline reproduz exatamente a AV1.

## Descrição do ataque

Evasão é alterar um malware para que o modelo o classifique como benigno (um falso negativo), **sem quebrar o executável**. Testei dois ataques, ambos levantados na análise de viabilidade da atividade assíncrona, que concluiu que os ataques mais viáveis contra este modelo são os de caixa-preta por mutação, porque ele decide por features de estrutura, baratas de alterar.

**Ataque 1 — Anexar conteúdo ao fim do PE.**
Fonte: **MITRE ATLAS**, estudo de caso **AML.CS0003** (*Bypassing Cylance's AI Malware Detection*), técnica **AML.T0015** (*Evade ML Model*).
Como funciona: no caso Cylance, os pesquisadores inferiram o que o detector valorizava e anexaram trechos de arquivos limpos ao malware até achar um sufixo que invertia o veredito. Anexar bytes ao *overlay* (região depois da última seção do PE) mantém o programa funcional e, neste modelo, muda **uma única feature**: o `filesize`. Não muda número de seções, cabeçalhos, entry point nem alinhamentos, porque esses campos descrevem o que vem antes do overlay.
Por que escolhi: a análise de viabilidade apontou-o como o mais viável — caixa-preta pura (só o veredito), entrada sempre válida, e `filesize` é a 3ª feature mais importante do modelo (0,166).

**Ataque 2 — Manipular os campos de estrutura do PE.**
Fonte: **OWASP ML01:2023** (*Input Manipulation Attack*).
Como funciona: o atacante recompila o malware com configurações de linker típicas de software benigno, ajustando os 5 campos de layout que a AV1 identificou como marcadores da origem da coleta: `image_base`, `file_alignment`, `section_alignment`, `size_of_headers` e `size_of_optional_header`. Não muda o comportamento do programa; muda só como o cabeçalho do PE "se parece".
Por que escolhi: a AV1 mostrou que o modelo separa malware de benigno em boa parte pela **origem/layout**, não pelo comportamento malicioso. Este ataque vai direto nessa dependência, então serve para testar se a fraqueza que eu mesmo documentei é explorável por um atacante.

Deixei de fora, de propósito, a evasão ótima de árvores (Kantchelian, ICML 2016): ela exige **caixa-branca** (ter as próprias árvores). Uso a ideia dela só como limite teórico de robustez na seção de pior caso.

## Metodologia

- **Ferramenta:** scikit-learn 1.9.1 (a mesma versão da AV1; o baseline reproduz exatamente os números da AV1), numpy 2.5.3, pandas 3.0.6, matplotlib 3.11.2.
- **Espaço de features (limitação assumida):** a base da AV1 contém as **features já extraídas**, não os binários. Por isso cada ataque é simulado alterando apenas as features que a manipulação mudaria num PE real, respeitando o que o atacante consegue mudar. Não gerei nem reexecutei executáveis. Essa escolha é declarada como limitação na avaliação.
- **Amostras atacadas:** parto dos **1.089 malwares do conjunto de teste que o modelo acerta** no limiar 0,37 (dos 1.131 malwares do teste, 42 já eram falsos negativos antes de qualquer ataque). A evasão é medida sobre quem o modelo de fato pegava.
- **Parâmetros de cada ataque:**
  - Ataque 1: `filesize += N`, com N de 0 a 64 MB (sem outra feature alterada).
  - Ataque 2: três intensidades — **2a** os 5 campos de layout recebem a mediana dos benignos; **2b** recebem os valores de um benigno real sorteado da base (valores conjuntos, que satisfazem as restrições de um PE válido: alinhamentos potência de 2, `section_alignment ≥ file_alignment`); **2c** o layout de um benigno sorteado **e** o `filesize` limitado à mediana benigna (recompilação enxuta). Não há ε: o ataque não é de gradiente. O benigno doador de cada amostra é sorteado **uma única vez** (seed 42) e reutilizado em todas as seções, para que os números sejam comparáveis entre si.
- **Tipo de acesso:** ataque 1 é **caixa-preta** (só o veredito); ataque 2 é **caixa-cinza** (o atacante intui quais campos pesam, o que a análise de viabilidade sustenta por tentativa e erro contra o veredito). Nenhum usa as árvores internas.
- **Validade do executável:** ataque 1 é append puro no overlay — o PE continua executável e só o `filesize` cresce. Ataque 2 copia valores de layout de binários benignos reais, que correspondem a recompilar com outras opções de linker; não altera código nem imports.
- **Protocolo:** o modelo e o limiar são fixados **antes** do ataque; o ataque só mexe nas amostras de teste; o treino e a validação não são tocados. As métricas são as da AV1.

## Resultados: antes e depois do ataque

**Métricas da classe malware** (conjunto de teste, limiar 0,37). Para o ataque, cada malware do teste é substituído pela sua versão manipulada; os benignos não mudam.

| Métrica (classe malware) | Sem ataque (baseline AV1) | Ataque 1 (+10 MB) | Ataque 2c (layout + filesize) |
|---|---|---|---|
| Precisão | 0,982 | 0,983 | 0,978 |
| Revocação (recall) | **0,963** | **1,000** | **0,803** |
| F1 | 0,972 | 0,991 | 0,882 |
| PR-AUC | 0,997 | 0,999 | 0,986 |
| ROC-AUC | 0,973 | 0,994 | 0,894 |
| Falsos negativos (malware liberado) | 42 | 0 | 223 |
| Falsos positivos (benigno bloqueado) | 20 | 20 | 20 |

**Escalada do ataque 2** (fração dos 1.089 malwares detectados que passa a evadir): ataque 1 com +64 MB **0,0%**; 2a (layout = mediana) **8,7%**; 2b (layout de um benigno) **11,8%**; 2c (layout + filesize) **18,3%** (199 amostras). Um campo de layout por vez (= mediana benigna): `size_of_headers` sozinho leva a 4,9%, os outros quatro a ≤ 0,6% — o efeito vem da combinação, com `size_of_headers` como o campo mais influente.

![Evasão por tipo de manipulação](figuras/evasao_por_ataque.png)

**Matrizes de confusão** (teste, limiar 0,37), antes e depois do ataque 2c. Os falsos negativos (malware classificado como benigno) saltam de 42 para 223 (os 199 que evadem mais 24 dos 42 que o modelo já não pegava; os outros 18 passam a ser detectados); os falsos positivos ficam em 20, porque o ataque não toca nos benignos.

![Matriz de confusão — baseline](figuras/cm_base.png)
![Matriz de confusão — após o ataque 2c](figuras/cm_ataque.png)

### Reteste com defesa: treino adversarial

Para medir (não só recomendar) uma defesa, retreinei o modelo incluindo, no conjunto de treino, cópias dos malwares de treino com o layout já normalizado como no ataque 2c, ainda rotuladas como malware — é o *adversarial training* que Anderson (2018) e Kantchelian (2016) apontam. O limiar foi reescolhido na validação pela mesma regra da AV1 (0,39). Os doadores dessas cópias são sorteados à parte, só entre benignos de treino; o ataque de teste é o mesmo da tabela acima.

- **Custo no modelo limpo (pequeno):** recall de malware 0,963 → **0,961**, F1 0,972 → **0,968**, falsos positivos 20 → 29.
- **Efeito no ataque:** a evasão do ataque 2c cai de **18,3% para 1,6%** do malware detectado, e o recall de malware sob ataque volta de 0,803 para **0,978**. Ensinar ao modelo que "layout benigno não garante benigno" fecha quase todo o vetor, a um custo pequeno no uso normal (9 benignos a mais bloqueados no teste).

Complemento não medível aqui: **validação de entrada** (OWASP ML01) — checar no servidor a coerência entre os campos declarados do PE e o arquivo real (por exemplo, se as seções declaradas batem com o conteúdo). Não dá para medir no espaço de features, porque exigiria o binário; descrevo como controle adicional ao treino adversarial.

### Pior caso de robustez (limite teórico, caixa-branca)

Como limite superior da fragilidade (ideia de Kantchelian, caixa-branca, sem exigir que exista um PE válido com aqueles valores), medi a menor mudança que inverte cada malware detectado, normalizando progressivamente os campos mais importantes para a mediana benigna:

- **100% dos 1.089 malwares detectados invertem**, todos com no máximo 9 dos 28 campos; a **mediana é de 5 campos**.
- Com 1 campo, 4,4% invertem; com 3 campos, 23,6%; com 5 campos, 56,0%.

Ou seja, no pior caso (atacante com acesso total), o modelo é muito frágil — poucos campos bastam. O ataque 2 realista (caixa-cinza, PE válido) fica bem abaixo desse limite (18,3%), o que é esperado: a validade do executável restringe o atacante.

![Defesa e pior caso de robustez](figuras/defesa_e_robustez.png)

### Robustez do resultado: limiar e variantes da AV1

**O resultado depende do limiar?** O ataque 2c é mais eficaz quanto mais permissivo o limiar: evasão de **12,1% em 0,30**, **18,3% em 0,37** e **29,5% em 0,50** (em cada limiar, sobre o malware detectado naquele limiar). Um detector calibrado para recall alto (limiar baixo) é mais difícil de evadir por este ataque.

**E contra as variantes de features da AV1?** Rodei o mesmo ataque 2c contra os três modelos da AV1, cada um com o limiar reescolhido na validação pela regra da aula:

| Modelo | Campos de layout que restam | Recall de malware: sem ataque → após 2c |
|---|---|---|
| Original (28 features) | 5 | 0,963 → 0,803 |
| Alt. 1a: sem as 18 features zeradas (10) | 5 | 0,958 → 0,832 |
| Alt. 1b: sem zeradas e sem origem (5) | 0 | 0,959 → **0,969** |

Este é o fecho do ciclo AV1 → AV2: a variante **1b**, que na AV1 **removeu** as features de origem/layout (e por isso piorou o recall de benigno), fica **praticamente imune** ao ataque de layout — o recall de malware nem cai. O que era um custo na AV1 (perder as pistas de origem) vira uma defesa na AV2. Confirma, dos dois lados, que a fraqueza do modelo original é a dependência da origem.

## Avaliação dos resultados

**Ficaram dentro do esperado? Em parte, com uma inversão que vale destacar.** O ataque 1, apontado como o mais viável na análise, **não só falha como é contraproducente**: anexar bytes leva o recall de malware a 1,000 (os 42 falsos negativos do baseline passam a ser detectados). O único efeito residual aparece com anexos pequenos: +100 KB faz 2 dos 1.089 detectados escaparem (0,2%); a partir de 1 MB, nenhum. O motivo é concreto e verificável: na base, o malware tem arquivo maior que o benigno (mediana 276 KB contra 157 KB) e o modelo associa arquivo grande a malware; aumentar o `filesize` empurra a amostra para **mais fundo** na região de malware. Só ajudaria se o atacante pudesse **diminuir** o `filesize`, o que não é possível sem quebrar o programa. O modelo é acidentalmente robusto a esse ataque — não por defesa, mas pela direção da feature.

**O que chamou a atenção.** O ataque que funciona (2) não mexe no tamanho e sim no layout: fazer o malware parecer, nos campos de cabeçalho, um binário compilado como os benignos da coleta derruba o recall de **0,963 para 0,803** (falsos negativos de 42 para 223; 18,3% do malware que o modelo pegava passa a escapar), **sem tocar no recall de benigno**. Isso prova, pelo lado do atacante, o achado central da AV1: o modelo decide em boa parte pela origem/layout do arquivo. E a defesa fecha a história: o treino adversarial derruba a evasão para 1,6% a custo pequeno, e o modelo 1b (sem as features de origem) já nasce imune.

**Limitações.**
1. **Espaço de features:** o ataque é simulado nas features; não gerei nem reexecutei PEs. As alterações respeitam o que cada manipulação muda num PE válido, mas não há prova de execução.
2. **Evasão parcial:** 18,3% é uma fração; o modelo original ainda pega a maioria, porque features de tamanho de código e de dados continuam distinguindo. O valor sobe com limiares mais permissivos.
3. **Caixa-cinza:** o ataque 2 assume que o atacante descobre quais campos pesam; a análise de viabilidade sustenta isso por sondagem do veredito, mas é uma suposição.
4. **Base antiga e enviesada:** dados de 2018, com benignos de uma única fonte; os números não valem para um detector de produção, e o viés de origem é mais forte aqui do que seria num dataset bem construído.
5. **Validação de entrada não medida:** só descrita, porque exigiria o binário.

**Mitigações (coerentes com os artigos e com a AV1):** treino adversarial com amostras evasivas (medido: evasão 18,3% → 1,6%); não expor a probabilidade em produção, só o veredito, para dificultar a sondagem; monitorar submissões repetidas de variantes do mesmo arquivo; validar a coerência do PE no servidor; e avaliar sempre com split por procedência, como na AV1, para não confundir reconhecer a origem com detectar malware.

## Referências

- MITRE ATLAS. **AML.CS0003 — Bypassing Cylance's AI Malware Detection** (estudo de caso). Disponível em: https://atlas.mitre.org/studies/AML.CS0003
- MITRE ATLAS. **AML.T0015 — Evade ML Model** (técnica). Disponível em: https://atlas.mitre.org/techniques/AML.T0015
- OWASP. **ML01:2023 — Input Manipulation Attack**. OWASP Machine Learning Security Top 10. Disponível em: https://owasp.org/www-project-machine-learning-security-top-10/docs/ML01_2023-Input_Manipulation_Attack
- UCI Machine Learning Repository. **Malware static and dynamic features VxHeaven and Virus Total** (id 541), base usada na AV1 e na AV2. Disponível em: https://archive.ics.uci.edu/dataset/541/malware+static+and+dynamic+features+vxheaven+and+virus+total
- ANDERSON, H. S. et al. **Learning to Evade Static PE Machine Learning Malware Models via Reinforcement Learning**. arXiv:1801.08917, 2018. Disponível em: https://arxiv.org/abs/1801.08917
- KANTCHELIAN, A.; TYGAR, J. D.; JOSEPH, A. D. **Evasion and Hardening of Tree Ensemble Classifiers**. ICML, 2016. Disponível em: https://arxiv.org/abs/1509.07892
- PEDREGOSA, F. et al. **Scikit-learn: Machine Learning in Python**. JMLR 12, 2011. Documentação do `RandomForestClassifier` e das métricas usadas: https://scikit-learn.org/stable/
- Repositório com o notebook, o relatório e as figuras: [github.com/rafaelholder/CESAR-2026.2-ia-ciberseguranca.](https://github.com/rafaelholder/CESAR-2026.2-ia-ciberseguranca.) (`notebooks/av2_ataque_evasao_detector_malware.ipynb` e pasta `av2/`)

## Uso de IA

Declaro que utilizei a ferramenta Claude Code nas etapas de implementação e execução dos experimentos (reprodução do modelo da AV1, simulação dos ataques e da defesa no espaço de features, pior caso de robustez, varredura de limiar e variantes, métricas e gráficos) e de redação deste relatório, em conformidade com o Catálogo de IA do CESAR. Nenhum dado sensível foi inserido; todos os números vêm da execução real sobre a base pública UCI 541, e assumo responsabilidade integral pelo conteúdo final.

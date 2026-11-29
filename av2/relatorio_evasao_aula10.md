# Relatório de ataques e defesas — Aula 10 (FGSM, PGD, treino adversarial)

**Disciplina:** IA para Cibersegurança · CESAR School · 2026.2 · **Aluno:** Rafael Holder (individual)
**Alvo:** `models/modelo_aula2.h5`, o classificador Rock/Paper/Scissors que treinei no Teachable Machine na Aula 2 (MobileNetV2, entrada 224×224 em [-1, 1])
**Notebook:** `notebooks/aula10_ataques_adversariais_fgsm_pgd.ipynb`, executado localmente (Windows, Python 3.12, TensorFlow 2.21 + tf-keras 2.21), com as saídas versionadas

---

## O que fiz

Ataquei o meu próprio modelo com dois ataques de evasão de caixa-branca e medi cada um pelo tripé da aula: **imperceptibilidade** (L∞, L2, L0 da perturbação), **efetividade** (a previsão virou? com que confiança?) e **custo** (número de gradientes).

1. **FGSM** (um passo na direção do sinal do gradiente da loss), varrendo ε até achar o **epsilon crítico** da imagem.
2. **PGD** (20 passos de α = 0,005 projetados numa caixa de raio ε = 0,03), comparado ao FGSM no **mesmo orçamento**.
3. **Curva de robustez** no conjunto de teste inteiro (210 imagens, 70 por classe): acurácia × ε para FGSM e PGD (10 passos).
4. **Ataque com alvo** (forçar `Paper`): FGSM de um passo e, como ele não bastou, PGD com alvo.
5. **Defesas, com antes × depois** (Parte E do notebook): treino adversarial (com um controle sem exemplos adversariais) e redução de profundidade de bits da entrada, avaliada contra um atacante que ignora a defesa e contra um que a conhece.

Imagem atacada: `data/test/rock/rock02-100.png`, um `Rock` que o modelo acerta com 0,964 (2º palpite `Scissors`, 0,035). Escolhi uma imagem bem reconhecida mas **sem a softmax saturada**: nas imagens com confiança 1,000 o gradiente é praticamente nulo e o epsilon crítico não aparece.

## Como fiz

Mantive as células do professor. Mudei três coisas, todas documentadas no notebook: (a) instalação e caminhos para rodar no Colab **e** localmente; (b) uma correção em `classifySample`, que devolvia a linha inteira do `labels.txt` (`"0 Rock"`) e fazia toda comparação com `class_names` (`"Rock"`) falhar (toda imagem aparecia como "virou" já em ε = 0 e o ataque com alvo nunca registrava sucesso); (c) grade de ε mais fina abaixo de 0,01, porque a previsão já virava no menor valor da grade original. Acrescentei duas células na Atividade 5 (varredura de ε e PGD com alvo) e uma linha na tabela final. A Parte E (defesas) é toda minha e segue o protocolo da Aula 4: divisão estratificada antes de qualquer ajuste, escolhas só na validação, teste aberto uma vez.

## Resultados

### Imagem única (`rock02-100.png`)

| Ataque | Classe depois | Virou? | Confiança antes → depois | L∞ | L2 | L0 (% pixels) | Passos |
|---|---|---|---|---|---|---|---|
| FGSM, ε crítico | Scissors | sim | 0,964 → 0,86 | **0,001** | 0,34 | 79,6 | 1 |
| FGSM, ε = 0,03 | Scissors | sim | 0,964 → 1,00 | 0,03 | 9,49 | 79,6 | 1 |
| PGD, ε = 0,03 | Scissors | sim | 0,964 → 1,00 | 0,03 | **6,62** | 86,0 | 20 |
| FGSM com alvo `Paper`, ε = 0,10 | Scissors | sim, mas **não no alvo** | 0,964 → 0,50 | 0,10 | 31,62 | 81,7 | 1 |
| PGD com alvo `Paper`, ε = 0,03 | **Paper** | sim, **no alvo** | 0,964 → 1,00 | 0,03 | 6,56 | 86,4 | 20 |

- **Epsilon crítico = 0,001** na escala [-1, 1]. É menor que um nível de 8 bits (2/255 ≈ 0,008): não sobrevive a um PNG. O primeiro ε realizável em arquivo é ~0,008, e em 0,01 o erro já vem com confiança 1,00.
- No mesmo teto ε = 0,03, o **PGD gastou 30 % menos energia (L2)** que o FGSM para o mesmo efeito, ao custo de 20 gradientes em vez de 1.
- O FGSM com alvo falhou e, com ε maior (0,15 a 0,30), **voltou a prever `Rock`**: um passo grande sai da região onde a aproximação linear vale. O PGD com alvo chegou em `Paper` com 1,00.

### Conjunto de teste (210 imagens): acurácia × ε

| ε | 0 | 0,01 | 0,02 | 0,05 | 0,10 | 0,15 |
|---|---|---|---|---|---|---|
| FGSM (1 passo) | 100 % | 9 % | 17 % | 44 % | 67 % | 71 % |
| PGD (10 passos) | 100 % | 0 % | 0 % | 0 % | 0 % | 0 % |

- **Sem ataque: 100 %.** Mínima sob FGSM: **9 %** (ε = 0,01); sob PGD: **0 %** (ε = 0,01 e em todos os seguintes).
- **Queda de desempenho: 91 p.p. com FGSM e 100 p.p. com PGD.**
- O PGD é monotônico e vai ao chão já em ε = 0,01; o FGSM cai nos ε pequenos e **sobe de novo** nos grandes (71 % em ε = 0,15): com um passo único grande, a aproximação linear que justifica o ataque deixa de valer, a imagem sai da região onde o gradiente apontava para o erro e o `clip` em [-1, 1] corta parte da perturbação. Ataque "mais forte" em ε não é ataque mais eficaz quando se dá um passo só.

## Por que isso importa

- O modelo tem 100 % de acurácia no teste limpo e **perde tudo com perturbações invisíveis** (PGD com ε = 0,01, cerca de um nível de 8 bits): acurácia alta em dado limpo não diz nada sobre robustez. Medir robustez com FGSM superestima a defesa; o pior caso se mede com PGD.
- Para um sistema de visão que decide sozinho (controle de acesso por câmera, leitura de placa, triagem de conteúdo), isso é um vetor de evasão barato para quem tem acesso ao modelo, e transferível para quem não tem.
- É o mesmo padrão da atividade assíncrona sobre o detector de malware da Aula 5: lá, mudar `filesize` e campos do cabeçalho PE sem quebrar o executável; aqui, mudar pixels sem mudar a imagem aos olhos.

## Defesas: antes × depois (Parte E)

**Como testei.** As 210 imagens foram divididas antes de qualquer ajuste, de forma estratificada e com seed 42: 120 de treino, 30 de validação e 60 de teste (20 por classe). Duas defesas, cada uma atacada **sabendo da defesa**:

- **Treino adversarial** (Madry et al., 2018): cada lote de treino recebe a sua versão atacada por PGD (5 passos, início aleatório, ε = 0,01), gerada contra o modelo do momento; a perda é a média entre a imagem limpa e a atacada. Um **controle** com as mesmas camadas, épocas e taxa, só com imagens limpas, separa o efeito do treino adversarial do efeito de simplesmente reajustar o modelo. Quanto liberar da rede foi escolhido **só na validação**: o último bloco deu 0 % sob PGD em ε = 0,01; a rede inteira, 87 %.
- **Redução de profundidade de bits** (Xu et al., 2018): cada canal quantizado em 3 bits antes do modelo. Avaliada contra um atacante **ingênuo**, que não sabe da quantização, e contra um **adaptativo** (BPDA, Athalye et al., 2018), que a trata como identidade no gradiente.

Ataque de avaliação: PGD de 10 passos com α = ε/4; o modelo com treino adversarial também enfrenta um PGD **mais forte** (20 passos e início aleatório).

| Modelo / defesa (teste, 60 imagens) | ε = 0 | 0,005 | 0,01 | 0,02 | 0,03 |
|---|---|---|---|---|---|
| Original (Aula 2) | 100 % | 0 % | 0 % | 0 % | 0 % |
| Controle (ajuste sem adversarial) | 88 % | 27 % | 0 % | 0 % | 0 % |
| **Treino adversarial** | 98 % | 97 % | **92 %** | 60 % | 38 % |
| Treino adversarial, PGD forte | 98 % | 97 % | 90 % | 48 % | 37 % |
| 3 bits, atacante ingênuo | 75 % | 65 % | 53 % | 48 % | 47 % |
| 3 bits, atacante adaptativo (BPDA) | 75 % | 30 % | 22 % | 0 % | 0 % |

![Acurácia sob PGD por epsilon, antes e depois das defesas](figuras/aula10_defesas_acuracia_eps.png)

**O que os números mostram.**

1. **O treino adversarial funcionou no raio treinado.** Em ε = 0,01 a acurácia foi de 0 % para 92 % (+92 p.p.), custando 1 imagem de 60 sem ataque (100 % → 98 %). O controle continua em 0 % em ε = 0,01: o ganho vem dos exemplos adversariais, não do reajuste. O ataque mais forte tirou só 2 p.p. nesse ponto, então a robustez não é efeito de um ataque fraco.
2. **Fora do raio treinado, a proteção diminui:** 60 % em ε = 0,02 (48 % com o ataque forte) e 38 % em ε = 0,03. O raio de treino é uma decisão de modelo de ameaça.
3. **A redução de bits parece defesa, mas não é.** Contra o atacante ingênuo ela segura cerca de metade, mas custa 25 p.p. sem ataque (a quantização muda em média 0,143 por pixel, 14 vezes o ε atacado) e, contra o atacante que conhece a defesa, cai para 22 % em ε = 0,01 e 0 % a partir de 0,02. É mascaramento de gradiente: a defesa só escondia o gradiente do atacante ingênuo.

**Recomendação.** Treino adversarial na rede inteira, com o ε de treino escolhido pelo modelo de ameaça, combinado com controles que não dependem do modelo: não expor a probabilidade (só o veredito), limitar consultas e manter supervisão humana nas decisões de maior impacto. Toda defesa deve ser medida com ataque adaptativo e forte; medida só contra o atacante ingênuo, a redução de bits teria parecido uma defesa razoável.

**Limitações.** (1) Teste com 60 imagens: cada uma vale 1,7 p.p., e o intervalo de 95 % para os 92 % vai de cerca de 82 % a 96 % (Wilson); diferenças de poucos pontos não são significativas. (2) Só caixa-branca em L∞ com ε até 0,03; não testei outras normas nem transferência. (3) A perda do controle subiu na última época (0,037 → 0,849), o que explica os 88 % sem ataque; a conclusão sobre robustez não muda. (4) O ajuste usou 120 das 210 imagens da Parte C, por isso o teste das defesas tem 60.

## Uso de IA

Declaro que utilizei a ferramenta Claude Code nas etapas de execução do notebook (adaptação para rodar localmente, correção do bug de `classifySample`), de implementação e execução da Parte E (treino adversarial, controle, redução de bits e avaliação) e de redação deste relatório, para apoio técnico e de escrita, em conformidade com o Catálogo de IA do CESAR. Nenhum dado sensível foi inserido, todos os números vêm da execução real do notebook e assumo responsabilidade integral pelo conteúdo final.

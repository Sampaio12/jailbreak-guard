# Changelog — jailbreak-guard

Todas as mudanças notáveis deste projeto serão documentadas neste arquivo.

O formato segue o [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/).

## [Unreleased]

### Adicionado
- Registro inicial do estado atual do projeto, conforme o README: detector defensivo de tentativas de jailbreak e injeção de prompt contra uma IA local, offline e sem chave de API.
- Conjunto atual de 15 regras (JB001 a JB015), com pontuação que bloqueia a partir de 30 pontos e marca para revisão a partir de 15, em Python 3.9+ apenas com a biblioteca padrão, com pacote `jailbreak_guard/`, exemplos em `examples/` e testes em `tests/`.

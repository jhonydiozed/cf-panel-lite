# CF Panel Lite 0.3.1

Painel leve e independente para gerenciar DNS de load balancers autorizados no Cloudflare e XUIOne. **Não importa nem substitui automaticamente o CF Panel anterior.**

## Funcionalidades

- Cadastro de integrações Cloudflare + XUIOne, token e senha criptografados no banco local.
- Sincronização de zonas ativas acessíveis ao token e LBs da tabela `servers` do XUIOne, excluindo o Main protegido. A lista de zonas é validada na API a cada cinco minutos ou sob demanda pelo botão **Sincronizar domínios agora**. Só zonas com leitura DNS confirmada ficam disponíveis nos seletores. Zonas removidas são retiradas do catálogo operacional; referências históricas são preservadas.
- Rotação por LB entre 5 e 60 minutos (padrão sugerido de 30); **0 pausa novas criações e rotações**, mas mantém a limpeza das filas já vencidas.
- Quantidade de subdomínios por domínio por LB (1–20, padrão 2). Sem seleção: todas as zonas ativas sincronizadas do token. Seleção específica: somente essas zonas. Uma zona selecionada indisponível bloqueia a próxima criação daquele LB até revisão, sem apagar a geração ativa.
- Configuração em massa de LBs marcados ou de todos os disponíveis, além de configuração individual e criação/rotação manual.
- Grupos de até 100 operações por zona usando o endpoint oficial `/dns_records/batch`; criação e exclusão em requisições separadas.
- Banco persistente local SQLite com uma geração ativa e no máximo uma em preparação por LB. Após gravação dos novos DNS no XUIOne, a geração anterior entra em carência de no mínimo 30 minutos; não é rotacionada novamente.
- Exclusão em lote apenas de DNS criados e identificados pelo Lite (ID, nome, conteúdo e marcador de propriedade); confirmação por inventário completo para registros que já não existem. Depois, remove os nomes exatos do XUIOne de forma idempotente, preservando domínios alheios.
- A perda de acesso a uma zona não confirma que seus registros DNS foram excluídos. Gerações em preparação ou em carência que incluem zonas revogadas são preservadas e aguardam restauração de acesso para reconciliação. Outras gerações continuam normalmente.
- Se uma resposta da API se perder, os nomes e identificadores de propriedade já estarão registrados localmente. O worker reconcilia antes de repetir o lote.
- Limite conservador de 750 requisições HTTP em janela móvel de 300 segundos para esta instalação, leitura de cabeçalhos de limitação e espera integral de `Retry-After` (com margem). Operações pendentes são retomadas sem contabilizar 429 como exclusão ou criação realizada.
- Dashboard com DNS ativos gerenciados, em criação, em carência e exclusões vencidas. Filtros por integração, LB e estado, com paginação. Eventos e histórico de gerações excluídas são mantidos por sete dias.

## Navegação do painel

- **Visão geral:** resumo das integrações, worker, DNS ativos, carência, exclusões vencidas e próximos ciclos.
- **Integrações:** adicionar e editar credenciais, testar Cloudflare e XUIOne separadamente.
- **Domínios:** visualizar somente as zonas atualmente autorizadas e solicitar nova sincronização.
- **Load Balancers:** consultar IPs e domínios no XUIOne, selecionar as zonas permitidas por LB ou atribuir um conjunto de domínios a vários LBs marcados.
- **Rotação automática:** configurar intervalo, quantidade e carência por LB, por seleção de LBs ou em massa; pausar automação sem limpar as filas.
- **Operações CDN:** criar DNS faltantes, rotacionar individualmente ou em lote e agendar exclusões confirmadas.
- **Registros DNS:** pesquisar subdomínios e filtrar por integração, LB, estado ou exclusões vencidas.
- **Atividade:** consultar o histórico paginado e pesquisar eventos.

Na aba **Rotação automática**, marque os LBs e preencha apenas os campos desejados; vazio preserva o valor individual. **Pausar selecionados** define rotação 0 somente nas máquinas marcadas. Na aba **Load Balancers**, marque as máquinas e os domínios e clique em **Aplicar domínios aos selecionados**. A atribuição substitui os domínios dessas máquinas, sem mudar tempo, quantidade ou carência. Para receber todos os domínios atuais e futuros, escolha explicitamente **Todos do token**. Não há alteração de LBs desmarcados. A edição em massa é atômica: se algum LB não puder receber a alteração, nenhum dos selecionados é modificado. As alterações respeitam a política de geração e carência já existente.

Os formulários mantêm a página selecionada e redirecionam depois de salvar, evitando reenviar operações ao atualizar o navegador. A alteração dos domínios atribuídos preserva quantidade, intervalo e carência; a alteração da rotação preserva os domínios atribuídos. A atualização de versão mantém as configurações existentes.

## Instalação — Ubuntu 22.04 ou 24.04

A instalação é isolada de propósito: código em `/opt/cf-panel-lite`, estado e chave em `/var/lib/cf-panel-lite`, serviços `cf-panel-lite-*` e HTTP privado em `127.0.0.1:9000` por padrão nas novas instalações. Não instala nem reconfigura Nginx, PHP ou MariaDB local. Requer systemd e acesso de rede aos serviços remotos.

Clone o repositório por HTTPS quando público ou configure acesso GitHub por SSH (deploy key somente leitura, ou chave do seu usuário autorizado) quando privado. Não coloque tokens em URLs ou scripts.

```bash
apt-get update
apt-get install -y git
git clone git@github.com:jhonydiozed/cf-panel-lite.git /opt/cf-panel-lite
cd /opt/cf-panel-lite
bash install.sh
```

O instalador usa pacotes oficiais do Ubuntu (Python 3, PyMySQL, cryptography e Gunicorn), roda testes locais e solicita a senha de administrador. Use uma senha de pelo menos 12 caracteres.

Para abrir de seu computador, execute:

```bash
ssh -N -L 9000:127.0.0.1:9000 root@IP_DA_VPS
```

Acesse **http://127.0.0.1:9000** enquanto o túnel estiver aberto. O servidor web não é exposto diretamente à internet. Para um domínio próprio, utilize um proxy reverso HTTPS de sua preferência, apontando para `http://127.0.0.1:9000`, e defina `CF_LITE_SECURE_COOKIE=1` em `/etc/cf-panel-lite.env` (reinicie somente `cf-panel-lite-web.service`). Não exponha HTTP sem TLS publicamente.

### Acesso direto IP:9000 (sem usar o proxy existente)

Para permitir acesso ao painel por qualquer IP, substitua o último comando de instalação por:

```bash
bash install.sh --direct
```

O endereço HTTP será `http://IP_DA_VPS:9000`. Não há solicitação de IP autorizado: qualquer cliente poderá abrir a página de login, mas somente uma sessão autenticada terá acesso ao painel. Se desejar restrição opcional, use `bash install.sh --direct --allow-from IP_DO_CLIENTE`. A lista opcional usa o endereço real da conexão, não cabeçalhos de proxy. HTTP não criptografa credenciais; prefira HTTPS para instalações públicas.

A porta pode ser alterada com `--port 9001`, por exemplo. As portas 80, 443 e 8080 são proibidas pelo instalador; qualquer porta ocupada é recusada antes de instalar pacotes. O instalador não modifica Nginx, PHP, MariaDB, UFW ou iptables. Se o firewall existente bloquear a porta, revise a regra da porta 9000 conforme sua política atual.

A configuração permanece em `/etc/cf-panel-lite.env`; o update não sobrescreve esse arquivo. Instalações anteriores sem configuração de bind explícita continuam em 127.0.0.1:8095 e não mudam de porta ao atualizar.

## Configuração e primeiro teste

1. Crie um API token Cloudflare restrito às zonas desejadas, com permissões **Zone / Zone / Read** e **Zone / DNS / Edit**. Não é necessária a Global API Key.
2. Configure uma integração: nome, token, host/porta do banco do XUIOne, nome do banco, usuário, senha e ID do Main. Use uma rede privada, VPN ou túnel protegido para MySQL; o conector MySQL desta versão não negocia TLS explicitamente. O usuário de banco precisa de SELECT nos campos `servers.id`, `servers.server_name`, `servers.server_ip`, `servers.domain_name` e UPDATE de `servers.domain_name`. Use tabela transacional InnoDB.
3. Ao salvar, Cloudflare e XUIOne ganham testes independentes, com último horário, resultado e mensagem de erro. Clique em **Atualizar status** após o ciclo do worker (normalmente a cada 10 segundos quando ocioso). O teste Cloudflare verifica a listagem de zonas e leitura DNS; o teste XUIOne consulta a tabela servers. Nenhum teste cria ou exclui DNS. Permissões de escrita são validadas na operação efetiva. Se um teste falhar, é possível editar dados sem expor o token/senha armazenados e testar novamente. Se o worker não registrar execução, consulte seu timer e journal. Selecione o LB de teste. Nenhum LB inicia automaticamente habilitado. Configure 30 min, quantidade 2, carência 30 min e as zonas desejadas.
4. Aguarde o worker confirmar o novo lote. Confira os nomes no Cloudflare e no XUIOne. Confirme que o Main e os demais domínios permanecem intocados.
5. Faça um ciclo de rotação do LB de teste para validar a carência e a exclusão. Só depois configure todos os LBs. A ação “Configurar todos os LBs” mantém a seleção individual de zonas, mas aplica quantidade, rotação e carência informadas a todos os LBs disponíveis.

**Importante para migração:** não rode os dois workers gerenciando os mesmos LBs. O Lite não adota nem exclui automaticamente registros criados pelo CF Panel antigo, incluindo suas filas pendentes. Faça a migração separadamente, com backup e inventário; evite deletar DNS de produção às cegas. Use outra VPS ou os mesmos recursos somente após controlar o gerenciamento anterior. Um cadastro por banco XUI é permitido; evite cadastrar o mesmo banco com aliases de host.

### Operações manuais

Mesmo com rotação automática em 0, o botão **Criar DNS** cria uma geração conforme os domínios e a quantidade configurados. **Rotacionar DNS** substitui a geração atual e preserva a antiga durante a carência. Ações em massa permitem criar DNS nos LBs sem geração ativa ou rotacionar todos os LBs disponíveis. A ação explícita **Excluir DNS** exige confirmação, pausa a rotação do LB e agenda sua geração ativa para exclusão após pelo menos 30 minutos, sem criar substituta; use-a somente quando quiser desativar os DNS do LB. Excluir em massa funciona da mesma forma. Não são descartadas gerações em preparação: conclua-as antes de solicitar exclusão. Registros externos/manuais não são adotados nem removidos pelo Lite.

Os dois testes de conexão podem ser executados separadamente; uma falha na Cloudflare não impede o inventário XUI. Quando o XUI estiver conectado, os domínios existentes em cada LB podem ser consultados nos detalhes da configuração. Isso inclui nomes não gerenciados pelo Lite. Os resultados de conexão são da última verificação, não monitoramento contínuo.

### Exemplo: 16 LBs, 5 zonas, 2 DNS por zona

`16 × 5 × 2 = 160 DNS ativos gerenciados`.

Na primeira criação, supondo que a listagem de cada zona caiba em uma página, são 5 chamadas de inventário e 5 chamadas POST em lote, em vez de 160 POST individuais. A sincronização inicial e a limpeza têm chamadas adicionais. O Cloudflare pode contabilizar limites específicos além do número de requisições HTTP; não prometemos que o provedor nunca retornará 429.

Uma rotação cria outra geração de 160 DNS, mantém os anteriores em carência e atualiza a geração ativa. Com rotação de 30 minutos e carência de 30 minutos, o volume típico é 160 ativos + 160 antigos. Em intervalos menores, várias gerações antigas podem coexistir: com 5 minutos e 30 minutos de carência, podem existir até 6 gerações em carência em regime normal, além da ativa e de uma eventual preparação; atrasos de API podem aumentar temporariamente esse número. Os contadores são separados.

A confirmação de criação é feita pela API, **não** é garantia de propagação DNS instantânea. O Lite preserva a geração antiga durante a carência para reduzir interrupções. A quantidade ativa exibida é a quantidade gerenciada pela aplicação, não uma auditoria em tempo real de todos os registros externos.

## Operação

```bash
systemctl status cf-panel-lite-web.service cf-panel-lite-worker.timer --no-pager
journalctl -u cf-panel-lite-worker.service -f
```

Pausar todas as rotações mantendo limpeza: configure o intervalo de todos os LBs como 0 pelo painel (preservando quantidade e carência desejadas). A pausa não interrompe uma chamada remota já iniciada. Se houver uma geração parcialmente criada, ela fica preservada e é retomada quando o LB é habilitado novamente; não se permite alterar quantidade ou seleção enquanto há uma geração em preparação.

Para interromper inclusive a limpeza:

```bash
systemctl stop cf-panel-lite-worker.timer
# Aguarde o serviço oneshot terminar normalmente.
systemctl status cf-panel-lite-worker.service
```

Para retomar:

```bash
systemctl start cf-panel-lite-worker.timer
```

Atualização:

```bash
cd /opt/cf-panel-lite
bash update.sh
```

O update faz fast-forward somente da branch main, testa a versão candidata e aguarda o worker terminar antes do backup e atualização. Backups ficam em `/var/backups/cf-panel-lite/` com permissões restritas. Preserve **state.db + secret.key** juntos; a perda da chave deixa as credenciais criptografadas inutilizáveis. Não substitua o banco de produção com um banco vazio, nem execute outra instalação do Lite com os mesmos LBs simultaneamente.

Redefinir senha local (pausa o worker para evitar conflito de lock):

```bash
systemctl stop cf-panel-lite-worker.timer
cd /opt/cf-panel-lite
runuser -u cfpanellite -- /usr/bin/python3 manage.py password
systemctl start cf-panel-lite-worker.timer
```

## Testes

```bash
python3 -m unittest discover -s tests -v
bash -n install.sh update.sh
```

Os testes usam Cloudflare e XUI simulados e verificam lote de 160, domínios específicos, carência, exclusão de DNS ausente, falha/retomada, 429, limite local, proteção de registros alterados e login/CSRF. Esta é a primeira versão: não foi executada com seus tokens, banco XUI de produção ou systemd real. Faça primeiro o teste controlado de um único LB.

Esta versão tem um administrador local, sem os módulos de monitoramento, revenda, multiusuários, notificações e outras funções do painel completo. Não há importação ou adoção automática de DNS antigos. Credenciais de integrações podem ser editadas; a remoção direta de integrações não é oferecida enquanto houver histórico.

## Referências da API

- [Cloudflare Batch DNS Records](https://developers.cloudflare.com/api/dns/records/methods/bulk-apply/)
- [Batch record changes](https://developers.cloudflare.com/dns/manage-dns-records/how-to/batch-record-changes/)
- [API rate limits](https://developers.cloudflare.com/fundamentals/api/reference/limits/)
- [List DNS records](https://developers.cloudflare.com/api/dns/records/methods/list/)
- [List zones](https://developers.cloudflare.com/api/zones/methods/list/)

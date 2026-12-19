<script lang="ts">
  // 总览（设计稿 Main 和 Overview-*）：先回答三件事——现在安全吗、通吗、从哪出去（§12.1）
  import { post } from '../lib/api';
  import { app, clockOff, clockSkew, refresh, setTimeFromBrowser } from '../lib/app.svelte';
  import { failedHop, failSide, updatableSubs } from '../lib/down';
  import { countryName, flag } from '../lib/country';
  import { codeText, i18n, t } from '../lib/i18n.svelte';
  import { latency, rate, throughput } from '../lib/net';
  import type { TunBytes } from '../lib/types';
  import Hint from '../components/Hint.svelte';
  import Icon from '../components/Icon.svelte';
  import PortalCard from '../components/PortalCard.svelte';
  import Devices from './Devices.svelte';
  import { downLines } from '../lib/devices';

  let { goto }: { goto: (tab: 'lines' | 'nodes' | 'system', sub?: string) => void } = $props();
  // 只有笼统的"回滚了"、没有具体原因时不写原因
  const reasonText = (code: string | null | undefined) => (code && code !== 'rolled_back' ? codeText(code) : '');

  const st = $derived(app.status);
  // 当前吞吐（D129）：相邻两次询问的累计字节数之差；第一次、计数变小、隔得太久时不显示
  let prevBytes: TunBytes | null = null;
  let speed = $state<{ down: number; up: number } | null>(null);
  $effect(() => {
    const cur = st?.tun_bytes ?? null;
    speed = throughput(prevBytes, cur);
    prevBytes = cur;
  });
  // 会话没了（登录层盖着）时只有公开的状态：状态、原因、上联口、紧急断网这几项照样能显示
  const ps = $derived(app.status ?? app.pub);
  const view = $derived(app.view);
  const chain = $derived(view?.chains.find((c) => c.id === view?.active_chain) ?? null);
  // 分流规则用到的、指定给设备的线路里现在连接失败的（D99、D148），按名字
  const sideDown = $derived(downLines(view, st?.split_down ?? []));
  const splitDown = $derived(sideDown.split);
  // 当前线路的网段走快速通道（D137）：流量在设备的内核里直接进隧道，不经隧道程序。privd 定，用户不用设置
  const fast = $derived(!!chain && (st?.fast_lines ?? []).includes(chain.id));
  const kind = $derived.by(() => {
    const st = ps;
    if (!st) return 'busy';
    if (st.state === 'emergency') return 'emergency';
    if (st.locked) return 'lockdown';
    if (!st.uplink_up) return 'nouplink';
    if (st.state === 'fail_closed') return st.reason === 'line_down' || st.reason === 'pinned_line_down' ? 'down' : 'failed';
    if (st.state === 'switching' || st.state === 'starting' || st.state === 'unconfigured' || st.state === 'locked') return 'busy';
    return 'ok';
  });
  // 断网保护的原因在哪一侧：线路断了的（down）一定是线路；别的按原因的码分（隧道程序、防火墙是设备这一侧）
  const side = $derived(kind === 'failed' ? failSide(ps?.reason) : 'line');
  // 上联要网页登录（D114）：检测出来了，或者登录窗口开着
  const portal = $derived(!!st?.portal && (st.portal.state === 'required' || !!st.portal.window_secs));
  // WiFi 上联（§6.8）：上联没接通时，检查项和下一步按网线还是 WiFi 说
  const wlup = $derived(view?.wlup ?? null);
  const rolledBack = $derived(app.rollback ?? (ps?.reason === 'rolled_back' ? 'rolled_back' : null));
  // 设备页（D131）：总览上"在线设备"那一行进去，不是单独的标签
  let devicesOpen = $state(false);
  let confirmLockdown = $state(false);
  let busy = $state(false);
  let error = $state('');

  // 断网保护中的下一步（J2）：只给这时候真能做成的事
  const lineGroups = $derived(
    (chain?.hops ?? []).map((h) => view?.groups.find((g) => g.id === h.group)).filter((g) => g !== undefined),
  );
  const otherLines = $derived((view?.chains ?? []).filter((c) => c.id !== chain?.id));
  const pinnedGroup = $derived(
    ps?.reason === 'pinned_line_down' ? (lineGroups.find((g) => g.pinned && g.nodes.length > 1) ?? null) : null,
  );
  // 订阅经系统线路拉（§11.5）：系统线路就是断了的这条时（全局模式下总是这样），更新订阅也不会成功，不给这个选项
  const subGroups = $derived(updatableSubs(view, chain, ps?.reason));
  // 按出口国家挑不到节点（D127）：设了出口国家、又没有一个节点实测在这些国家里的群组，去改它的出口国家
  const countryGroups = $derived(
    ps?.reason === 'group_no_country_match'
      ? (view?.groups ?? []).filter(
          (g) =>
            g.policy !== 'manual' &&
            g.exit_countries.length > 0 &&
            !g.nodes.some((n) => !!n.exit_country && g.exit_countries.includes(n.exit_country)),
        )
      : [],
  );
  const canImport = $derived(otherLines.length === 0 && !pinnedGroup && countryGroups.length === 0);
  // "改回自动"的结果：放在卡片外面，线路恢复、卡片不见了以后也看得到
  let autoMsg = $state<{ level: 'ok' | 'fail' | 'info'; text: string } | null>(null);

  async function backToAuto(gid: string) {
    busy = true;
    autoMsg = { level: 'info', text: t('common.applying') };
    const r = await post('group_select', { id: gid });
    busy = false;
    autoMsg = r.ok
      ? { level: 'ok', text: t('nodes.auto_ok') }
      : { level: 'fail', text: r.rolled_back ? t('lines.rolled_back', { why: codeText(r.error) }) : codeText(r.error) };
    await refresh();
  }

  // 更换出口 IP（D130）：出口群组（当前线路最后一跳的群组）有两个以上节点时才有。结果放在卡片外面：
  // 换的时候状态是"正在切换"，已保护的卡片暂时不见
  const exitGroup = $derived(chain ? (view?.groups.find((g) => g.id === chain.hops[chain.hops.length - 1]?.group) ?? null) : null);
  let exitMsg = $state<{ level: 'ok' | 'fail' | 'info'; text: string } | null>(null);

  async function newExit() {
    const g = exitGroup;
    if (!g) return;
    busy = true;
    exitMsg = { level: 'info', text: t('common.applying') };
    const r = await post('new_exit', {});
    busy = false;
    // 没换成时下面的提示已经带着原因：不再另外显示"已撤销"的卡片
    if (r.rolled_back) app.rollback = null;
    await refresh();
    if (r.ok) {
      const node = app.view?.groups.find((x) => x.id === g.id)?.pinned?.name ?? '';
      exitMsg = { level: 'ok', text: t('overview.new_exit_ok', { node, group: g.name }) };
    } else {
      exitMsg = { level: 'fail', text: r.rolled_back ? t('overview.new_exit_failed', { why: codeText(r.error) }) : codeText(r.error) };
    }
  }

  // 断网保护中断在哪一跳（D100）：这一跳以前的照常画，进这一跳的线是红色虚线，之后的灰掉；不知道断在哪一跳时都灰掉
  const failAt = $derived(kind === 'down' ? failedHop(view, chain) : null);
  const reached = (i: number) => kind !== 'down' || (failAt !== null && i < failAt);

  function hopNode(gid: string, nodeId: string | undefined) {
    const g = view?.groups.find((x) => x.id === gid);
    return g?.nodes.find((n) => n.id === nodeId) ?? null;
  }

  async function lockdown(on: boolean) {
    busy = true;
    error = '';
    const r = await post('lockdown', { on });
    busy = false;
    confirmLockdown = false;
    if (!r.ok) error = codeText(r.error);
    await refresh();
  }

  // 设备的时钟有误、线路又不通（D85）：对时间敏感的协议连不上时，按这个浏览器的时间校准是唯一不需要网络的办法
  const showClock = $derived(app.status !== null && clockOff());
  let clockMsg = $state<{ level: 'ok' | 'fail'; text: string } | null>(null);

  async function setClock() {
    busy = true;
    const r = await setTimeFromBrowser();
    busy = false;
    clockMsg = r.ok ? { level: 'ok', text: t('time.set_ok') } : { level: 'fail', text: codeText(r.error) };
  }

  // 有安全更新（§14.3、D97）：隧道程序（自动安装没开、或者自动安装没成功）或者固件。升级进行中时不提示；
  // 普通的新版本只在"系统"页标出
  const busyUpgrade = (u: { state: string } | null | undefined) => !!u && !['done', 'rolled_back', 'failed'].includes(u.state);
  const secUpdate = $derived.by(() => {
    const u = st?.updates;
    if (busyUpgrade(st?.engine_upgrade) || busyUpgrade(st?.firmware_upgrade)) return null;
    if (u?.engine?.security) return { name: t('system.engine'), version: u.engine.version, page: 'engine' };
    if (u?.firmware?.security) return { name: t('system.firmware'), version: u.firmware.version, page: 'firmware' };
    return null;
  });

  // 固件升级以后第一次开机（§14.2、D96）：显示一次"已升级到 …"，用户点"确定"以后 privd 清掉它
  const heldPorts = $derived((view?.ports ?? []).filter((p) => p.state === 'held'));
  const fwDone = $derived(st?.firmware_upgrade?.state === 'done' ? st.firmware_upgrade : null);
  // 新固件试启动没有确认，设备回到了原来的系统（§14.5、D135）：也只显示一次，"确定"以后 privd 清掉
  const fwBack = $derived(st?.firmware_upgrade?.state === 'failed' && st.firmware_upgrade.error === 'firmware_rolled_back');

  async function ackFirmware() {
    await post('firmware_ack', {});
    await refresh();
  }

  async function recover() {
    busy = true;
    error = '';
    const r = await post('recover', {});
    busy = false;
    // 规则还不对：说清楚接下来怎么办（重启设备会重新装好规则）
    if (!r.ok) error = r.error?.startsWith('guard_') || r.error?.startsWith('routing_') ? t('emergency.still') : codeText(r.error);
    await refresh();
  }
</script>

{#if devicesOpen}
<Devices onback={() => (devicesOpen = false)} />
{:else}
<header class="top"><h1 class="ttl">{t('tab.overview')}</h1></header>
<main class="main">
  {#if fwDone}
    <div data-test="firmware-done"><Hint level="ok"><p class="strong">{t('firmware.done', { version: fwDone.version })}</p>
      <button class="btn link" type="button" onclick={ackFirmware} data-test="firmware-done-ok">{t('common.ok')}</button></Hint></div>
  {/if}
  {#if fwBack}
    <div data-test="firmware-rolled-back"><Hint level="fail"><p class="strong">{t('firmware.rolled_back')}</p>
      <p class="sm">{t('firmware.rolled_back_text')}</p>
      <button class="btn link" type="button" onclick={ackFirmware} data-test="firmware-rolled-back-ok">{t('common.ok')}</button></Hint></div>
  {/if}
  {#if kind === 'ok'}
    <section class="hero ok" data-test="state-ok">
      <div class="head"><span class="badge"><Icon name="shield-ok" cls="ic lg" /></span>
        <div><h2>{t('overview.ok')}</h2><p>{t('overview.ok_text')}</p></div></div>
      <dl class="facts foot">
        <div><dt>{t('overview.exit_ip')}</dt><dd class="mono" data-test="overview-exit-ip">{st?.exit_ip ?? t('overview.no_exit')}</dd></div>
        {#if st?.exit_ip && st.exit_country}<div><dt>{t('overview.exit_location')}</dt><dd data-test="overview-exit-country">{flag(st.exit_country)} {countryName(st.exit_country, i18n.lang)}</dd></div>{/if}
        <div><dt>{t('overview.line')}</dt><dd>{chain ? t('overview.line_quoted', { name: chain.name }) : '—'}{#if fast}{' '}<span class="chip out" title={t('overview.fast_path_tip')} data-test="fast-path">{t('overview.fast_path')}</span>{/if}</dd></div>
        {#if speed}<div><dt>{t('overview.throughput')}</dt><dd class="mono rates" data-test="throughput"><span class="nw">↓ {rate(speed.down)}</span> <span class="nw">↑ {rate(speed.up)}</span></dd></div>{/if}
      </dl>
    </section>
    {#if splitDown.length}
      <!-- 分流线路连接失败（D99）：命中规则的网站暂时无法访问，别的流量照常，所以状态仍是已保护 -->
      <div data-test="split-down"><Hint level="fail"><p class="strong">{t('split.down_title', { names: splitDown.join(t('ref.sep')) })}</p>
        <p class="sm">{t('split.down_text')}</p>
        <button class="btn link" type="button" onclick={() => goto('lines', 'split')} data-test="split-down-open">{t('split.open')}</button></Hint></div>
    {/if}
    {#if sideDown.devices.length}
      <!-- 指定给设备的线路连接失败（D148）：只有这些设备上不了网，状态仍是已保护 -->
      <div data-test="device-line-down"><Hint level="fail"><p class="strong">{t('devices.down_title', { names: sideDown.devices.join(t('ref.sep')) })}</p>
        <p class="sm">{t('devices.down_text')}</p>
        <button class="btn link" type="button" onclick={() => (devicesOpen = true)} data-test="device-line-down-open">{t('devices.open')}</button></Hint></div>
    {/if}
    {#if secUpdate}
      <div data-test="security-update"><Hint level="notice"><p class="strong">{t('overview.security_title')}</p>
        <p class="sm">{t('overview.security_text', { name: secUpdate.name, version: secUpdate.version })}</p>
        <button class="btn link" type="button" onclick={() => goto('system', secUpdate.page)} data-test="security-update-open">{t('overview.security_open')}</button></Hint></div>
    {/if}
  {:else if kind === 'busy'}
    <section class="hero busy" data-test="state-busy">
      <div class="head"><span class="badge"><span class="spin"></span></span>
        <div><h2>{t('overview.applying')}</h2><p>{t('overview.applying_text')}</p></div></div></section>
  {:else if kind === 'lockdown'}
    <section class="hero bad" data-test="state-lockdown">
      <div class="head"><span class="badge"><Icon name="power" cls="ic lg" /></span>
        <div><h2>{t('lockdown.title')}</h2><p>{t('lockdown.text')}</p></div></div></section>
    <button class="btn pri wide" type="button" disabled={busy} onclick={() => lockdown(false)} data-test="lockdown-off">{t('lockdown.off')}</button>
    <section class="card"><h2 class="cap">{t('lockdown.now')}</h2>
      <div><div class="row"><span>{t('lockdown.kept')}</span><span class="sm mut">{t('lockdown.kept_v')}</span></div>
        <div class="row"><span>{t('lockdown.wifi')}</span><span class="sm mut">{t('lockdown.wifi_v')}</span></div></div>
      <p class="sec2 sm">{t('lockdown.wipe_hint')}</p></section>
  {:else if kind === 'emergency'}
    <section class="hero bad" data-test="state-emergency">
      <div class="head"><span class="badge"><Icon name="shield-x" cls="ic lg" /></span>
        <div><h2>{t('emergency.title')}</h2><p>{t('emergency.text')}</p></div></div>
      <p class="foot"><span class="sec2">{t('down.reason')}</span>{codeText(ps?.reason)}</p></section>
    <button class="btn pri wide" type="button" disabled={busy} onclick={recover} data-test="recover">{t('emergency.recover')}</button>
    <p class="sec2 sm">{t('emergency.note')}</p>
  {:else if kind === 'nouplink' && wlup?.in_use}
    <!-- 用 WiFi 上联时（§6.8）：检查项、下一步都按 WiFi 说；记住的网络回到附近时设备自己连上 -->
    <section class="hero bad" data-test="state-nouplink">
      <div class="head"><span class="badge"><Icon name="plug" cls="ic lg" /></span>
        <div><h2>{t('nouplink.title')}</h2><p data-test="nouplink-text">{t('nouplink.wifi_text')}</p></div></div></section>
    <section class="card"><h2 class="cap">{t('nouplink.first')}</h2>
      <ul class="list" data-test="nouplink-checks"><li>{t('nouplink.wifi_check1')}</li><li>{t('nouplink.wifi_check2')}</li></ul>
      <p class="sec2 sm">{t('nouplink.wifi_auto')}</p></section>
    <section class="card"><h2 class="cap">{t('nouplink.wifi_q')}</h2>
      <button class="btn wide" type="button" onclick={() => goto('system', 'uplink')} data-test="nouplink-wifi">{t('nouplink.wifi_pick')}</button></section>
  {:else if kind === 'nouplink'}
    <section class="hero bad" data-test="state-nouplink">
      <div class="head"><span class="badge"><Icon name="plug" cls="ic lg" /></span>
        <div><h2>{t('nouplink.title')}</h2><p data-test="nouplink-text">{t('nouplink.text')}</p></div></div></section>
    <section class="card"><h2 class="cap">{t('nouplink.first')}</h2>
      <ul class="list" data-test="nouplink-checks"><li>{t('nouplink.check1')}</li><li>{t('nouplink.check2')}</li><li>{t('nouplink.check3')}</li></ul>
      <p class="sec2 sm">{t('nouplink.auto')}</p></section>
    <section class="card"><h2 class="cap">{t('nouplink.manual_q')}</h2>
      <button class="btn wide" type="button" onclick={() => goto('system', 'uplink')} data-test="nouplink-manual">{t('nouplink.manual')}</button></section>
    {#if wlup?.available}
      <!-- 网线连不上、这里只有 WiFi（酒店、机场）：直接去系统页上联方式的 WiFi 一栏 -->
      <section class="card"><h2 class="cap">{t('nouplink.wifi_alt_q')}</h2>
        <button class="btn wide" type="button" onclick={() => goto('system', 'uplink-wifi')} data-test="nouplink-wifi-alt">{t('nouplink.wifi_alt')}</button></section>
    {/if}
  {:else}
    <!-- 断网保护中。原因在设备这一侧（隧道程序、防火墙）时切换线路、导入解决不了，原因的那句话写明设备在做什么 -->
    <section class="hero bad" data-test="state-down">
      <div class="head"><span class="badge"><Icon name="shield-x" cls="ic lg" /></span>
        <div><h2>{t('down.title')}</h2><p data-test="down-text">{portal ? t('down.text_portal') : side === 'device' ? t('down.text_device') : t('down.text')}</p></div></div>
      {#if reasonText(ps?.reason)}<p class="foot"><span class="sec2">{t('down.reason')}</span><span data-test="down-reason">{reasonText(ps?.reason)}</span></p>{/if}
    </section>
    {#if portal}<PortalCard />{/if}
    <!-- 设了自己服务器的回显地址（D136）：线路检测只问它，回显服务停了所有线路都算断，清空就改用公共的检测地址 -->
    {#if app.view?.echo && !portal && side !== 'device'}
      <Hint level="info"><p class="sm" data-test="down-echo">{t('down.echo')}</p>
        <button class="btn wide" type="button" onclick={() => goto('system', 'echo')} data-test="down-echo-open">{t('down.echo_open')}</button></Hint>
    {/if}
    {#if showClock}
      <Hint level="info"><p class="strong" data-test="clock-off">{t('time.wrong_title')}</p>
        <p class="sm">{t('time.wrong_text', { min: Math.round(Math.abs(clockSkew() ?? 0) / 60000) })}</p>
        <button class="btn pri wide" type="button" disabled={busy} onclick={setClock} data-test="clock-set">{t('time.use_browser')}</button></Hint>
    {/if}
  {/if}

  {#if chain && (kind === 'ok' || kind === 'down' || kind === 'busy')}
    <section class="card" aria-labelledby="route-title">
      <h2 class="cap" id="route-title">{kind === 'ok' ? t('overview.path') : t('overview.line_name', { name: chain.name })}</h2>
      <ol class="path">
        <li class="hop"><span class="rail" aria-hidden="true"><span class="dot me"></span>
            <span class="ln" class:bad={kind === 'down' && failAt === 0} class:off={kind === 'down' && failAt !== 0}></span></span>
          <div class="hb"><div class="hn">{t('overview.this_device')}</div>
            <div class="hs" data-test="uplink-state">{!st?.uplink_up ? t('overview.uplink_down')
              : st.uplink_family === 'ipv6' ? t('overview.uplink_up_ipv6')
              : st.uplink_family === 'ipv6_nat64' ? t('overview.uplink_up_ipv6_nat64') : t('overview.uplink_up')}</div></div></li>
        {#each chain.hops as h, i (i)}
          {@const n = hopNode(h.group, h.selected?.id)}
          {@const dead = kind === 'down' && failAt === i}
          {@const next = i + 1 < chain.hops.length ? i + 1 : -1}
          <li class="hop" class:off={!reached(i) && !dead} data-test={'hop-' + i}>
            <span class="rail" aria-hidden="true">
              {#if dead}<span class="dot bad"><Icon name="x" /></span>{:else}<span class="dot" class:off={!reached(i)}></span>{/if}
              <span class="ln" class:bad={kind === 'down' && next >= 0 && failAt === next} class:off={!reached(i) || (kind === 'down' && next < 0)}></span></span>
            <div class="hb"><div class="hn"><span>{h.selected?.name ?? h.group_name}</span>
                {#if dead}<span class="chip bad" data-test="hop-dead">{t('nodes.dead')}</span>{/if}</div>
              <div class="hs">{t('overview.hop', { n: i + 1, group: h.group_name })}{#if h.selected}{' '}<span class="nw">{'· ' + t('proto.' + h.selected.protocol)}</span>{/if}{#if kind === 'ok' && n?.latency_ms != null}{' '}<span class="nw">{'· ' + latency(n.latency_ms)}</span>{/if}</div></div></li>
        {/each}
        <li class="hop" class:off={kind !== 'ok'}><span class="rail" aria-hidden="true"><span class="dot" class:end={kind === 'ok'} class:off={kind !== 'ok'}></span></span>
          <div class="hb last">
            {#if kind === 'ok'}
              <div class="hn"><span>{t('overview.site_sees')} <span class="mono strong">{st?.exit_ip ?? t('overview.no_exit')}</span></span></div>
              {#if st?.exit_ip && st.exit_country}<div class="hs" data-test="exit-country">{flag(st.exit_country)} {countryName(st.exit_country, i18n.lang)}</div>{/if}
            {:else}
              <div class="hn">{t('overview.site')}</div>
              <div class="hs">{kind === 'busy' ? t('overview.checking_exit') : t('overview.site_off')}</div>
            {/if}</div></li>
      </ol>
    </section>
  {/if}

  <!-- 线路断开（down）和别的原因（failed：设备这一侧，或者回退、不认识的码）都给下一步 -->
  {#if kind === 'down' || kind === 'failed'}
    <section class="card" data-test="down-next"><h2 class="cap">{t('down.next')}</h2>
      {#if side === 'device'}
        <p class="sm" data-test="down-device-next">{t('down.device_next')}</p>
      {:else}
        {#if otherLines.length}
          <!-- 要网页登录、或者时钟有误时，上面那张卡片的按钮才是下一步：切换线路退到次要 -->
          <button class="btn wide" class:pri={!portal && !showClock} type="button" onclick={() => goto('lines')} data-test="goto-lines"><Icon name="switch" />{t('down.switch')}</button>
        {/if}
        {#if pinnedGroup}
          <button class="btn wide" type="button" onclick={() => goto('nodes', 'group:' + pinnedGroup.id)} data-test="goto-nodes">{t('down.pick_node')}</button>
          <button class="btn wide" type="button" disabled={busy} onclick={() => backToAuto(pinnedGroup.id)} data-test="down-auto">{t('down.auto')}</button>
        {/if}
        {#each countryGroups as g (g.id)}
          <button class="btn wide" type="button" onclick={() => goto('nodes', 'group:' + g.id)} data-test={'down-countries-' + g.id}>{t('down.countries', { name: g.name })}</button>
        {/each}
        {#each subGroups as g (g.id)}
          <button class="btn wide" type="button" onclick={() => goto('nodes', 'update:' + g.id)} data-test={'down-update-' + g.id}>{t('down.update_sub', { name: g.name })}</button>
        {/each}
        {#if canImport}
          <button class="btn wide" type="button" onclick={() => goto('nodes', 'import')} data-test="down-import">{t('down.import')}</button>
        {/if}
        <p class="sec2 sm">{t('down.wait')}</p>
      {/if}
    </section>
  {/if}

  {#if autoMsg}<Hint level={autoMsg.level}><p data-test="down-auto-msg">{autoMsg.text}</p></Hint>{/if}
  {#if exitMsg}<Hint level={exitMsg.level}><p data-test="new-exit-msg">{exitMsg.text}</p></Hint>{/if}
  {#if clockMsg}<Hint level={clockMsg.level}><p data-test="clock-msg">{clockMsg.text}</p></Hint>{/if}
  {#if view?.wifi?.notice}<Hint level="notice"><p data-test="wifi-notice">{codeText(view.wifi.notice)}</p></Hint>{/if}
  {#each heldPorts as p (p.dev)}
    <!-- 有线口上接着另一台路由器或光猫（§7.3）：口隔离着，告诉用户怎么处理；处理好以后 privd 重新检测、自动放开 -->
    <div data-test={'port-held-' + p.dev}><Hint level="notice"><p class="strong">{t('port.held_title', { port: p.dev })}</p>
      <p class="sm">{t('port.held_text', { signal: t('port.signal.' + (p.signal ?? 'dhcp_server')) })}</p></Hint></div>
  {/each}

  {#if rolledBack && kind === 'ok'}
    <section class="card" data-test="rollback">
      <h3>{t('rollback.title')}</h3>
      <p class="sm sec2">{t('rollback.text')}</p>
      {#if reasonText(rolledBack)}<p class="sm"><span class="mut">{t('rollback.why')}</span> {reasonText(rolledBack)}</p>{/if}
      <button class="btn wide" type="button" onclick={() => (app.rollback = null)} data-test="rollback-ok">{t('common.ok')}</button>
    </section>
  {/if}

  {#if kind !== 'emergency'}
    <section class="card" aria-labelledby="safety-title" data-test="safety">
      <h2 class="cap" id="safety-title">{t('safety.title')}</h2>
      <div>
        <div class="row"><span class="rl"><Icon name="check" cls="ic okc" />{t('safety.firewall')}</span>
          <span class="sm mut">{t('safety.firewall_ok')}</span></div>
        <div class="row"><span class="rl"><Icon name="check" cls="ic okc" />{t('safety.dns')}</span><span class="sm mut">{kind === 'ok' ? t('safety.dns_ok') : t('safety.dns_blocked')}</span></div>
        <div class="row"><span class="rl"><Icon name={ps?.uplink_up ? 'check' : 'x'} cls={ps?.uplink_up ? 'ic okc' : 'ic badc'} />{t('safety.uplink')}</span>
          <span class="sm mut">{ps?.uplink_up ? t('safety.uplink_ok') : t('safety.uplink_bad')}</span></div>
      </div>
    </section>
  {:else}
    <section class="card" aria-labelledby="safety-title" data-test="safety">
      <h2 class="cap" id="safety-title">{t('safety.title')}</h2>
      <div><div class="row"><span class="rl"><Icon name="x" cls="ic badc" />{t('safety.firewall')}</span>
        <span class="sm mut">{t('safety.firewall_bad')}</span></div></div>
    </section>
  {/if}

  {#if view}
    <button class="lrow" type="button" onclick={() => (devicesOpen = true)} data-test="overview-devices">
      <Icon name="devices" /><span class="grow strong">{t('overview.devices')}</span>
      <span class="val" data-test="overview-devices-n">{t('overview.devices_n', { n: view.devices_online ?? 0 })}</span><Icon name="chev" cls="ic go" /></button>
  {/if}
  {#if kind === 'ok'}
    <button class="btn wide" type="button" onclick={() => goto('lines')} data-test="overview-switch"><Icon name="switch" />{t('overview.switch')}</button>
    {#if exitGroup && exitGroup.nodes.length > 1}
      <button class="lrow" type="button" disabled={busy} onclick={newExit} data-test="new-exit">
        <Icon name="refresh" /><span class="grow"><span class="strong">{t('overview.new_exit')}</span><br /><span class="sm mut">{t('overview.new_exit_text')}</span></span></button>
    {/if}
    <button class="lrow dng" type="button" onclick={() => (confirmLockdown = true)} data-test="lockdown-on">
      <Icon name="power" /><span class="grow"><span class="strong">{t('lockdown.button')}</span><br /><span class="sm mut">{t('lockdown.button_text')}</span></span>
      <Icon name="chev" cls="ic go" /></button>
  {/if}
  {#if confirmLockdown}
    <section class="card" data-test="lockdown-confirm">
      <h3>{t('lockdown.confirm_title')}</h3><p class="sm sec2">{t('lockdown.confirm_text')}</p>
      <div class="btns"><button class="btn" type="button" onclick={() => (confirmLockdown = false)}>{t('common.cancel')}</button>
        <button class="btn dng solid" type="button" disabled={busy} onclick={() => lockdown(true)} data-test="lockdown-yes">{t('lockdown.button')}</button></div>
    </section>
  {/if}
  {#if error}<Hint level="fail"><p>{error}</p></Hint>{/if}
</main>
{/if}

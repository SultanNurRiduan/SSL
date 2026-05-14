<?php
// ═══════════════════════════════════════════════════════════
//  LOGIKA PHP — SSL Certificate Generator
//  Tugas 7 · Kriptografi & Keamanan Komputer
//  RSA 2048-bit · SHA-256 · Self-Signed X.509 · 365 hari
// ═══════════════════════════════════════════════════════════

// ── Deteksi kapabilitas server ────────────────────────────
function get_server_caps(): array {
    return [
        'openssl_pkey_new'   => function_exists('openssl_pkey_new'),
        'openssl_csr_new'    => function_exists('openssl_csr_new'),
        'openssl_csr_sign'   => function_exists('openssl_csr_sign'),
        'openssl_x509_export'=> function_exists('openssl_x509_export'),
    ];
}

// ── Cari openssl.cnf ──────────────────────────────────────
function find_openssl_cnf(): ?string {
    $paths = [
        getenv('OPENSSL_CONF'),
        'C:/laragon/bin/php/php-8.1.10-Win32-vs16-x64/extras/ssl/openssl.cnf',
        'C:/laragon/bin/php/php-8.2.19-Win32-vs16-x64/extras/ssl/openssl.cnf',
        'C:/laragon/bin/php/php-8.3.7-Win32-vs16-x64/extras/ssl/openssl.cnf',
        'C:/xampp/php/extras/ssl/openssl.cnf',
        '/etc/ssl/openssl.cnf',
        '/usr/lib/ssl/openssl.cnf',
        '/usr/local/ssl/openssl.cnf',
        '/usr/local/etc/openssl/openssl.cnf',
    ];
    foreach ($paths as $p) {
        if ($p && file_exists($p)) return $p;
    }
    return null;
}

// ── Fungsi: Generate RSA Keypair + Self-Signed Certificate ─
function generate_ssl_certificate(array $dn_input): array {
    if (!function_exists('openssl_pkey_new') || !function_exists('openssl_csr_new')) {
        return ['error' => 'Fungsi OpenSSL tidak tersedia di server ini. Pastikan ekstensi php_openssl aktif.'];
    }

    $cnf = find_openssl_cnf();

    $config = [
        "digest_alg"       => "sha256",
        "private_key_bits" => 2048,
        "private_key_type" => OPENSSL_KEYTYPE_RSA,
    ];
    if ($cnf) $config['config'] = $cnf;

    // 1. Buat RSA Keypair baru
    $keyResource = @openssl_pkey_new($config);
    if (!$keyResource) {
        $err = openssl_error_string();
        return ['error' => 'Gagal membuat RSA Keypair. Error: ' . ($err ?: 'Tidak diketahui. Coba tambahkan OPENSSL_CONF ke environment variable atau pastikan php_openssl aktif.')];
    }

    // 2. Ekspor Private Key
    $privateKey = '';
    @openssl_pkey_export($keyResource, $privateKey, null, $config);
    if (!$privateKey) {
        return ['error' => 'Gagal mengekspor Private Key. ' . openssl_error_string()];
    }

    // 3. Susun Distinguished Name (DN)
    $country = strtoupper(substr(trim($dn_input['country']), 0, 2));
    $dn = [
        "countryName"            => $country,
        "stateOrProvinceName"    => trim($dn_input['state']),
        "localityName"           => trim($dn_input['locality']),
        "organizationName"       => trim($dn_input['org']),
        "commonName"             => trim($dn_input['cn']),
    ];

    // 4. Buat CSR (Certificate Signing Request)
    $csr = @openssl_csr_new($dn, $keyResource, $config);
    if (!$csr) {
        return ['error' => 'Gagal membuat CSR. ' . openssl_error_string()];
    }

    // 5. Self-sign CSR → Certificate berlaku 365 hari
    $x509 = @openssl_csr_sign($csr, null, $keyResource, 365, $config);
    if (!$x509) {
        return ['error' => 'Gagal menandatangani CSR. ' . openssl_error_string()];
    }

    // 6. Ekspor Certificate (.crt)
    $certificate = '';
    @openssl_x509_export($x509, $certificate);
    if (!$certificate) {
        return ['error' => 'Gagal mengekspor Certificate. ' . openssl_error_string()];
    }

    return [
        'private_key' => $privateKey,
        'certificate' => $certificate,
        'dn'          => $dn,
    ];
}

// ── Controller ────────────────────────────────────────────
$result   = null;
$formData = [
    'country'  => 'ID',
    'state'    => '',
    'locality' => '',
    'org'      => '',
    'cn'       => '',
];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $formData = [
        'country'  => $_POST['country']  ?? 'ID',
        'state'    => $_POST['state']    ?? '',
        'locality' => $_POST['locality'] ?? '',
        'org'      => $_POST['org']      ?? '',
        'cn'       => $_POST['cn']       ?? '',
    ];

    // Validasi
    $missing = [];
    foreach (['country'=>'Country','state'=>'State/Provinsi','locality'=>'Locality/Kota','org'=>'Organization','cn'=>'Common Name'] as $k=>$label) {
        if (trim($formData[$k]) === '') $missing[] = $label;
    }

    if (!empty($missing)) {
        $result = ['type'=>'error','msg'=>'Field berikut wajib diisi: ' . implode(', ', $missing)];
    } else {
        $out = generate_ssl_certificate($formData);
        if (isset($out['error'])) {
            $result = ['type'=>'error','msg'=>$out['error']];
        } else {
            $result = [
                'type'        => 'success',
                'private_key' => $out['private_key'],
                'certificate' => $out['certificate'],
                'dn'          => $out['dn'],
                'valid_days'  => 365,
                'key_bits'    => 2048,
                'algo'        => 'SHA-256',
            ];
        }
    }
}

$caps = get_server_caps();
$all_caps = !in_array(false, $caps, true);
?>
<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1.0"/>
<title>SSL Certificate Generator — Tugas 7</title>
<script src="https://cdn.tailwindcss.com"></script>
<link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.1/css/all.min.css"/>
<script>
tailwind.config = {
  theme: {
    extend: {
      fontFamily: {
        sans: ['"Sora"', 'sans-serif'],
        mono: ['"JetBrains Mono"', 'monospace'],
      },
      colors: {
        purple: {
          950: '#0e0720', 900: '#130d2e', 850: '#1a1040',
          800: '#231455', 750: '#2d1a6e', 700: '#3b1f85',
        },
      },
      animation: {
        fadeUp:   'fadeUp 0.5s ease both',
        pulse2:   'pulse2 2s ease-in-out infinite',
        scanline: 'scanline 3s linear infinite',
        shimmer:  'shimmer 2s linear infinite',
      },
      keyframes: {
        fadeUp:   { from:{opacity:'0',transform:'translateY(14px)'}, to:{opacity:'1',transform:'translateY(0)'} },
        pulse2:   { '0%,100%':{opacity:'1'}, '50%':{opacity:'.5'} },
        scanline: { from:{transform:'translateY(-100%)'}, to:{transform:'translateY(100vh)'} },
        shimmer:  { from:{backgroundPosition:'200% 0'}, to:{backgroundPosition:'-200% 0'} },
      },
    },
  },
}
</script>
<link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;600;700&family=Sora:wght@300;400;500;600;700&display=swap" rel="stylesheet"/>
<style>
  body {
    background:
      radial-gradient(ellipse 65% 55% at 75% 88%, rgba(20,210,180,.10) 0%, transparent 60%),
      radial-gradient(ellipse 60% 55% at 15% 15%, rgba(110,50,200,.18) 0%, transparent 55%),
      linear-gradient(140deg,#0e0720 0%,#1a1040 48%,#0d1628 100%);
    min-height:100vh;
  }
  body::before {
    content:''; position:fixed; inset:0; pointer-events:none; z-index:0;
    background:url("data:image/svg+xml,%3Csvg viewBox='0 0 300 300' xmlns='http://www.w3.org/2000/svg'%3E%3Cfilter id='n'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='.72' numOctaves='4' stitchTiles='stitch'/%3E%3C/filter%3E%3Crect width='100%25' height='100%25' filter='url(%23n)' opacity='.03'/%3E%3C/svg%3E");
  }
  .glass {
    background: rgba(38,22,80,.72);
    backdrop-filter: blur(20px);
    -webkit-backdrop-filter: blur(20px);
    border: 1px solid rgba(150,110,220,.22);
    box-shadow: 0 12px 60px rgba(0,0,0,.5), 0 1px 0 rgba(255,255,255,.05) inset;
  }
  .glass-result { background:rgba(100,55,165,.22); backdrop-filter:blur(12px); border:1px solid rgba(160,120,230,.30); }
  .glass-success { background:rgba(20,160,90,.12); border:1px solid rgba(74,222,128,.30); }
  .glass-error   { background:rgba(180,30,30,.15);  border:1px solid rgba(248,113,113,.35); }
  .glass-warning { background:rgba(120,80,10,.20);  border:1px solid rgba(251,191,36,.30); }

  .scan-overlay { position:absolute;inset:0;overflow:hidden;pointer-events:none;border-radius:inherit; }
  .scan-line    { position:absolute;width:100%;height:2px;
    background:linear-gradient(90deg,transparent,rgba(74,222,128,.25),transparent);
    animation:scanline 3s linear infinite; }

  .input-field {
    background: rgba(55,35,95,.65);
    border: 1px solid rgba(150,110,220,.22);
    color: #e2e8f0;
    width: 100%;
    padding: 11px 14px;
    border-radius: 12px;
    font-family: 'JetBrains Mono', monospace;
    font-size: 13px;
    outline: none;
    transition: border-color .2s, box-shadow .2s;
  }
  .input-field::placeholder { color: rgba(150,110,220,.35); }
  .input-field:focus {
    border-color: rgba(139,92,246,.6);
    box-shadow: 0 0 0 3px rgba(139,92,246,.12);
  }

  .copy-btn { transition:all .15s; }
  .copy-btn:hover { color:#a78bfa; }

  ::-webkit-scrollbar { width:5px; }
  ::-webkit-scrollbar-track { background:transparent; }
  ::-webkit-scrollbar-thumb { background:rgba(139,92,246,.35); border-radius:10px; }

  #toast {
    position:fixed; bottom:24px; left:50%; transform:translateX(-50%) translateY(60px);
    background:rgba(30,180,90,.92); color:#fff; padding:10px 22px;
    border-radius:12px; font-size:13px; font-weight:600;
    transition:transform .3s ease, opacity .3s ease;
    opacity:0; z-index:9999; pointer-events:none;
    border:1px solid rgba(74,222,128,.4);
    box-shadow:0 6px 24px rgba(0,0,0,.4);
    white-space:nowrap;
  }
  #toast.show { transform:translateX(-50%) translateY(0); opacity:1; }
  #toast.error-toast { background:rgba(180,30,30,.92); border-color:rgba(248,113,113,.4); }

  .shimmer-text {
    background: linear-gradient(90deg,#a78bfa,#c084fc,#818cf8,#a78bfa);
    background-size: 200% auto;
    -webkit-background-clip: text;
    background-clip: text;
    -webkit-text-fill-color: transparent;
    animation: shimmer 3s linear infinite;
  }

  .step-connector { width:2px; background:linear-gradient(180deg,rgba(139,92,246,.5),rgba(192,132,252,.2)); flex-shrink:0; }
</style>
</head>
<body class="font-sans text-purple-100 relative">

<!-- Toast -->
<div id="toast"></div>

<!-- DECORATIVE GLOWS -->
<div class="fixed inset-0 pointer-events-none z-0 overflow-hidden">
  <div class="absolute -top-32 -left-32 w-96 h-96 rounded-full" style="background:radial-gradient(circle,rgba(139,92,246,.14) 0%,transparent 70%)"></div>
  <div class="absolute bottom-12 -right-24 w-80 h-80 rounded-full" style="background:radial-gradient(circle,rgba(30,180,160,.10) 0%,transparent 70%)"></div>
  <div class="absolute top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[600px] h-[600px] rounded-full opacity-5" style="background:radial-gradient(circle,#8b5cf6 0%,transparent 70%)"></div>
</div>

<div class="relative z-10 max-w-2xl mx-auto px-4 py-12 pb-20">

  <!-- ── HEADER ── -->
  <div class="text-center mb-10 animate-fadeUp">
    <div class="inline-flex items-center gap-2 px-4 py-2 rounded-full text-xs font-semibold tracking-widest uppercase text-violet-300 mb-5"
         style="background:rgba(139,92,246,.14);border:1px solid rgba(139,92,246,.3)">
      <i class="fa-solid fa-certificate"></i>
      Kriptografi &amp; Keamanan Komputer · Tugas 7
    </div>
    <h1 class="text-3xl md:text-4xl font-bold tracking-tight leading-tight mb-3">
      SSL <span class="shimmer-text">Certificate</span><br/>
      <span class="text-violet-300">Generator</span>
    </h1>
    <p class="text-sm text-purple-400 max-w-sm mx-auto leading-relaxed">
      Pembuatan sertifikat digital dengan <span class="font-mono text-violet-400">RSA-2048</span><br/>
      menggunakan <span class="font-mono text-violet-400">openssl_csr_sign()</span> di PHP
    </p>
  </div>

  <!-- ── SERVER CAPABILITY ── -->
  <div class="glass rounded-2xl p-4 mb-5 animate-fadeUp" style="animation-delay:.02s">
    <p class="text-xs font-bold uppercase tracking-widest text-purple-400 mb-3">
      <i class="fa-solid fa-server mr-1"></i>Kapabilitas Server
    </p>
    <div class="grid grid-cols-2 gap-2">
      <?php
      $cap_labels = [
        'openssl_pkey_new'    => 'Generate Keypair',
        'openssl_csr_new'     => 'Buat CSR',
        'openssl_csr_sign'    => 'Sign Certificate',
        'openssl_x509_export' => 'Export CRT',
      ];
      foreach ($caps as $fn => $available):
      ?>
      <div class="flex items-center gap-2 rounded-lg px-3 py-2 text-xs font-mono"
           style="background:rgba(20,10,50,.5);border:1px solid rgba(139,92,246,.15)">
        <i class="fa-solid <?= $available ? 'fa-circle-check text-green-400' : 'fa-circle-xmark text-red-400' ?>"></i>
        <span class="<?= $available ? 'text-green-300' : 'text-red-300' ?>"><?= $cap_labels[$fn] ?></span>
      </div>
      <?php endforeach; ?>
    </div>
    <?php if (!$all_caps): ?>
    <p class="text-xs text-amber-400 mt-3 flex items-start gap-2">
      <i class="fa-solid fa-triangle-exclamation mt-0.5 shrink-0"></i>
      <span>Beberapa fungsi OpenSSL tidak tersedia. Jalankan di <strong>Laragon / XAMPP</strong> dengan ekstensi <code class="font-mono bg-purple-900/50 px-1 rounded">php_openssl</code> aktif.</span>
    </p>
    <?php endif; ?>
  </div>

  <!-- ── ALUR KERJA ── -->
  <div class="glass rounded-2xl p-6 mb-5 animate-fadeUp" style="animation-delay:.05s">
    <h2 class="text-sm font-bold text-purple-100 mb-4 flex items-center gap-2">
      <span class="block w-1 h-4 rounded-full" style="background:linear-gradient(180deg,#a78bfa,#c084fc)"></span>
      <i class="fa-solid fa-diagram-project text-violet-400 text-xs"></i>
      Alur Pembuatan SSL Certificate
    </h2>
    <div class="grid grid-cols-5 gap-1 text-center text-xs items-center">
      <?php
      $steps_flow = [
        ['fa-key',           'violet', 'RSA Keypair',      'openssl_pkey_new()'],
        ['fa-file-signature','fuchsia','Buat CSR',         'openssl_csr_new()'],
        ['fa-pen-nib',       'pink',   'Self-Sign',        'openssl_csr_sign()'],
        ['fa-file-shield',   'teal',   'Export .crt',      'openssl_x509_export()'],
        ['fa-lock',          'green',  'Certificate',      'PEM Format'],
      ];
      $flow_colors = [
        'violet'  => ['#8b5cf6','text-violet-300','rgba(139,92,246,.2)','rgba(139,92,246,.3)'],
        'fuchsia' => ['#c084fc','text-fuchsia-300','rgba(192,132,252,.18)','rgba(192,132,252,.28)'],
        'pink'    => ['#f472b6','text-pink-300','rgba(244,114,182,.18)','rgba(244,114,182,.28)'],
        'teal'    => ['#2dd4bf','text-teal-300','rgba(45,212,191,.18)','rgba(45,212,191,.28)'],
        'green'   => ['#4ade80','text-green-300','rgba(74,222,128,.18)','rgba(74,222,128,.28)'],
      ];
      foreach ($steps_flow as $i => [$icon, $clr, $label, $fn]):
        [$hex,$tcls,$bg,$border] = $flow_colors[$clr];
      ?>
      <div class="rounded-xl py-3 px-1" style="background:<?= $bg ?>;border:1px solid <?= $border ?>">
        <i class="fa-solid <?= $icon ?> <?= $tcls ?> block text-lg mb-1"></i>
        <p class="<?= $tcls ?> font-semibold leading-tight"><?= $label ?></p>
        <p class="text-purple-600 mt-1 font-mono" style="font-size:9px"><?= $fn ?></p>
      </div>
      <?php if ($i < count($steps_flow)-1): ?>
      <div class="flex items-center justify-center">
        <i class="fa-solid fa-chevron-right text-purple-600 text-xs"></i>
      </div>
      <?php endif; ?>
      <?php endforeach; ?>
    </div>
  </div>

  <!-- ── MAIN FORM CARD ── -->
  <div class="glass rounded-2xl p-8 mb-5 animate-fadeUp" style="animation-delay:.08s">

    <h2 class="text-base font-bold text-purple-100 mb-5 flex items-center gap-3">
      <span class="block w-1 h-5 rounded-full" style="background:linear-gradient(180deg,#a78bfa,#c084fc)"></span>
      <i class="fa-solid fa-terminal text-violet-400 text-sm"></i>
      Form Distinguished Name (DN)
    </h2>

    <form method="POST" action="">

      <!-- ROW 1: Country + State -->
      <div class="grid grid-cols-2 gap-4 mb-4">
        <div>
          <label class="block text-xs font-medium text-purple-400 mb-2 tracking-wide">
            <i class="fa-solid fa-flag mr-1 opacity-70"></i>Country Code
            <span class="text-purple-600 font-normal">[ISO 2-huruf]</span>
          </label>
          <input type="text" name="country" maxlength="2"
                 value="<?= htmlspecialchars($formData['country']) ?>"
                 placeholder="ID"
                 class="input-field uppercase"
                 oninput="this.value=this.value.toUpperCase()">
        </div>
        <div>
          <label class="block text-xs font-medium text-purple-400 mb-2 tracking-wide">
            <i class="fa-solid fa-map mr-1 opacity-70"></i>State / Provinsi
          </label>
          <input type="text" name="state"
                 value="<?= htmlspecialchars($formData['state']) ?>"
                 placeholder="Kalimantan Barat"
                 class="input-field">
        </div>
      </div>

      <!-- ROW 2: Locality + Org -->
      <div class="grid grid-cols-2 gap-4 mb-4">
        <div>
          <label class="block text-xs font-medium text-purple-400 mb-2 tracking-wide">
            <i class="fa-solid fa-city mr-1 opacity-70"></i>Locality / Kota
          </label>
          <input type="text" name="locality"
                 value="<?= htmlspecialchars($formData['locality']) ?>"
                 placeholder="Pontianak"
                 class="input-field">
        </div>
        <div>
          <label class="block text-xs font-medium text-purple-400 mb-2 tracking-wide">
            <i class="fa-solid fa-building mr-1 opacity-70"></i>Organization Name
          </label>
          <input type="text" name="org"
                 value="<?= htmlspecialchars($formData['org']) ?>"
                 placeholder="Universitas Tanjungpura"
                 class="input-field">
        </div>
      </div>

      <!-- ROW 3: Common Name full width -->
      <div class="mb-6">
        <label class="block text-xs font-medium text-purple-400 mb-2 tracking-wide">
          <i class="fa-solid fa-globe mr-1 opacity-70"></i>Common Name
          <span class="text-purple-600 font-normal">[domain / FQDN]</span>
        </label>
        <input type="text" name="cn"
               value="<?= htmlspecialchars($formData['cn']) ?>"
               placeholder="www.namamu.com"
               class="input-field">
      </div>

      <!-- BUTTONS -->
      <div class="grid grid-cols-2 gap-3">
        <button type="submit"
          class="flex items-center justify-center gap-2 py-3 rounded-xl font-bold text-sm text-white transition-all duration-200 hover:-translate-y-0.5 active:scale-95"
          style="background:linear-gradient(135deg,#7c3aed,#8b5cf6);box-shadow:0 4px 18px rgba(109,40,217,.4);">
          <i class="fa-solid fa-certificate"></i>
          Generate Certificate
        </button>
        <a href="?" class="flex items-center justify-center gap-2 py-3 rounded-xl font-semibold text-sm text-violet-300 transition-all duration-200 hover:-translate-y-0.5 hover:text-violet-200"
           style="background:rgba(139,92,246,.12);border:1px solid rgba(139,92,246,.35);">
          <i class="fa-solid fa-rotate-left"></i>
          Reset Form
        </a>
      </div>

    </form>

    <!-- ── RESULT ── -->
    <?php if ($result): ?>
    <div class="mt-6 animate-fadeUp">

      <?php if ($result['type'] === 'error'): ?>
      <!-- ERROR -->
      <div class="glass-error rounded-2xl p-5">
        <p class="text-xs font-bold uppercase tracking-widest text-red-400 mb-2">
          <i class="fa-solid fa-triangle-exclamation mr-1"></i>Error
        </p>
        <p class="text-sm text-red-200 font-mono leading-relaxed"><?= htmlspecialchars($result['msg']) ?></p>
      </div>

      <?php elseif ($result['type'] === 'success'): ?>
      <!-- SUCCESS -->
      <div class="relative rounded-2xl p-5 glass-success">
        <div class="scan-overlay"><div class="scan-line"></div></div>
        <div class="relative">
          <!-- Status bar -->
          <div class="flex items-center gap-3 mb-4">
            <div class="w-10 h-10 rounded-full flex items-center justify-center shrink-0"
                 style="background:rgba(74,222,128,.2);border:1px solid rgba(74,222,128,.4)">
              <i class="fa-solid fa-certificate text-green-400 text-lg"></i>
            </div>
            <div>
              <p class="text-xs font-bold uppercase tracking-widest text-green-400">Sertifikat SSL Berhasil Dibuat</p>
              <p class="text-sm font-semibold text-green-300 mt-0.5">RSA-2048 · SHA-256 · Valid 365 Hari</p>
            </div>
          </div>

          <!-- Meta DN grid -->
          <div class="grid grid-cols-3 gap-2 mb-4">
            <?php
            $meta = [
              ['Country',       $result['dn']['countryName'],         'fa-flag'],
              ['State',         $result['dn']['stateOrProvinceName'], 'fa-map'],
              ['Locality',      $result['dn']['localityName'],        'fa-city'],
              ['Organization',  $result['dn']['organizationName'],    'fa-building'],
              ['Common Name',   $result['dn']['commonName'],          'fa-globe'],
              ['Key / Algo',    'RSA-2048 / SHA-256',                 'fa-key'],
            ];
            foreach ($meta as [$label, $val, $icon]):
            ?>
            <div class="rounded-xl px-3 py-2" style="background:rgba(10,5,30,.5);border:1px solid rgba(139,92,246,.15)">
              <p class="text-xs text-purple-500 mb-0.5 font-mono" style="font-size:10px">
                <i class="fa-solid <?= $icon ?> mr-1 opacity-60"></i><?= $label ?>
              </p>
              <p class="text-xs font-semibold text-violet-300 break-all font-mono"><?= htmlspecialchars($val) ?></p>
            </div>
            <?php endforeach; ?>
          </div>

          <!-- Private Key -->
          <div class="mb-3">
            <div class="flex items-center justify-between mb-1.5">
              <span class="text-xs font-bold text-red-300">
                <i class="fa-solid fa-lock mr-1"></i>Private Key (.key)
                <span class="text-purple-500 font-normal ml-1">— RAHASIA, jangan disebarkan</span>
              </span>
              <button type="button" onclick="copyText('out-privkey')" class="copy-btn text-xs text-purple-500 hover:text-violet-300 font-mono">
                <i class="fa-regular fa-copy mr-1"></i>Copy
              </button>
            </div>
            <pre id="out-privkey"
                 class="text-xs font-mono break-all whitespace-pre-wrap rounded-xl p-3 overflow-x-auto max-h-44 overflow-y-auto leading-relaxed"
                 style="background:rgba(10,5,30,.75);border:1px solid rgba(248,113,113,.2);color:#fca5a5"><?= htmlspecialchars($result['private_key']) ?></pre>
          </div>

          <!-- Certificate -->
          <div>
            <div class="flex items-center justify-between mb-1.5">
              <span class="text-xs font-bold text-green-300">
                <i class="fa-solid fa-file-shield mr-1"></i>SSL Certificate (.crt)
              </span>
              <button type="button" onclick="copyText('out-cert')" class="copy-btn text-xs text-purple-500 hover:text-violet-300 font-mono">
                <i class="fa-regular fa-copy mr-1"></i>Copy
              </button>
            </div>
            <pre id="out-cert"
                 class="text-xs font-mono break-all whitespace-pre-wrap rounded-xl p-3 overflow-x-auto max-h-44 overflow-y-auto leading-relaxed"
                 style="background:rgba(10,5,30,.75);border:1px solid rgba(74,222,128,.2);color:#86efac"><?= htmlspecialchars($result['certificate']) ?></pre>
          </div>

        </div>
      </div>

      <?php endif; ?>
    </div>
    <?php endif; ?>

  </div><!-- /card -->

  <!-- ── KODE PHP CARD ── -->
  <div class="glass rounded-2xl p-7 mb-5 animate-fadeUp" style="animation-delay:.10s">
    <h2 class="text-base font-bold text-purple-100 mb-4 flex items-center gap-3">
      <span class="block w-1 h-5 rounded-full" style="background:linear-gradient(180deg,#a78bfa,#c084fc)"></span>
      <i class="fa-solid fa-code text-violet-400 text-sm"></i>
      Implementasi PHP — Fungsi Utama
    </h2>

    <div class="rounded-xl p-4 font-mono text-xs leading-7 overflow-x-auto"
         style="background:rgba(10,5,30,.75);border:1px solid rgba(139,92,246,.18)">
      <p class="text-purple-500 mb-2 font-sans text-xs">
        <i class="fa-brands fa-php mr-1 text-violet-400"></i>ssl_generator.php — Inti Proses Pembuatan CRT
      </p>
<pre class="text-purple-200 whitespace-pre"><span class="text-fuchsia-400">// 1. Buat RSA Keypair baru</span>
$config = [<span class="text-amber-300">"digest_alg"</span> => <span class="text-green-400">"sha256"</span>, <span class="text-amber-300">"private_key_bits"</span> => <span class="text-teal-300">2048</span>];
$keyResource = <span class="text-green-400">openssl_pkey_new</span>($config);
<span class="text-green-400">openssl_pkey_export</span>($keyResource, $privateKey);

<span class="text-fuchsia-400">// 2. Susun DN (Distinguished Name)</span>
$dn = [
  <span class="text-amber-300">"countryName"</span>         => <span class="text-green-400">"ID"</span>,
  <span class="text-amber-300">"stateOrProvinceName"</span>  => <span class="text-green-400">"Kalimantan Barat"</span>,
  <span class="text-amber-300">"localityName"</span>         => <span class="text-green-400">"Pontianak"</span>,
  <span class="text-amber-300">"organizationName"</span>     => <span class="text-green-400">"Universitas Tanjungpura"</span>,
  <span class="text-amber-300">"commonName"</span>           => <span class="text-green-400">"www.namamu.com"</span>,
];

<span class="text-fuchsia-400">// 3. Buat CSR (Certificate Signing Request)</span>
$csr = <span class="text-green-400">openssl_csr_new</span>($dn, $keyResource, $config);

<span class="text-fuchsia-400">// 4. Self-sign CSR → berlaku 365 hari</span>
$x509 = <span class="text-green-400">openssl_csr_sign</span>($csr, <span class="text-violet-300">null</span>, $keyResource, <span class="text-teal-300">365</span>, $config);

<span class="text-fuchsia-400">// 5. Ekspor Private Key & Certificate ke string PEM</span>
<span class="text-green-400">openssl_x509_export</span>($x509, $certificate);
<span class="text-fuchsia-400">// → Cetak $privateKey dan $certificate ke textarea</span></pre>
    </div>
  </div>

  <!-- ── LANGKAH PENGGUNAAN ── -->
  <div class="glass rounded-2xl p-7 mb-5 animate-fadeUp" style="animation-delay:.13s">
    <h2 class="text-base font-bold text-purple-100 mb-5 flex items-center gap-3">
      <span class="block w-1 h-5 rounded-full" style="background:linear-gradient(180deg,#a78bfa,#c084fc)"></span>
      <i class="fa-solid fa-list-check text-violet-400 text-sm"></i>
      Langkah Penggunaan
    </h2>

    <div class="space-y-0">
      <?php
      $steps = [
        ['fa-server',       'violet', 'Jalankan di Server PHP',
         'Upload file ke folder <code class="font-mono text-violet-300 text-xs bg-purple-900/50 px-1 rounded">htdocs</code> (XAMPP) atau <code class="font-mono text-violet-300 text-xs bg-purple-900/50 px-1 rounded">www</code> (Laragon). Pastikan ekstensi <code class="font-mono text-violet-300 text-xs bg-purple-900/50 px-1 rounded">php_openssl</code> aktif di php.ini.'],
        ['fa-keyboard',     'fuchsia','Isi Form DN',
         'Masukkan identitas: Country (<code class="font-mono text-violet-300 text-xs bg-purple-900/50 px-1 rounded">ID</code>), State/Provinsi, Kota, Nama Organisasi, dan Common Name/domain.'],
        ['fa-bolt',         'teal',   'Generate Certificate',
         'Klik tombol <strong class="text-teal-300">Generate Certificate</strong>. PHP akan membuat RSA Keypair → CSR → Self-signed X.509 (.crt) secara otomatis.'],
        ['fa-camera',       'green',  'Screenshot Output',
         'Tampilan Private Key dan Certificate (.crt) muncul di layar dalam blok textarea. <strong class="text-green-300">Screenshot hasilnya</strong> untuk laporan tugas.'],
      ];
      $step_colors = [
        'violet'  => ['#8b5cf6','text-violet-300'],
        'fuchsia' => ['#c084fc','text-fuchsia-300'],
        'teal'    => ['#2dd4bf','text-teal-300'],
        'green'   => ['#4ade80','text-green-300'],
      ];
      foreach ($steps as $i => [$icon, $clr, $title, $desc]):
        [$hex, $tcls] = $step_colors[$clr];
      ?>
      <div class="flex gap-4 <?= $i < count($steps)-1 ? 'pb-5' : '' ?>">
        <div class="flex flex-col items-center shrink-0">
          <div class="w-8 h-8 rounded-full flex items-center justify-center text-xs font-bold" style="background:<?= $hex ?>22;border:1px solid <?= $hex ?>55">
            <i class="fa-solid <?= $icon ?> <?= $tcls ?> text-xs"></i>
          </div>
          <?php if ($i < count($steps)-1): ?>
          <div class="step-connector mt-1 flex-1" style="min-height:24px"></div>
          <?php endif; ?>
        </div>
        <div class="flex-1 pb-1">
          <p class="text-sm font-bold <?= $tcls ?> mb-1"><?= $i+1 ?>. <?= $title ?></p>
          <p class="text-xs text-purple-400 leading-relaxed"><?= $desc ?></p>
        </div>
      </div>
      <?php endforeach; ?>
    </div>
  </div>

</div><!-- /wrapper -->

<!-- ── FOOTER ── -->
<footer class="relative z-10 mt-4 pb-10">
  <div class="max-w-2xl mx-auto px-4">
    <div class="glass rounded-2xl px-8 py-6 flex flex-col sm:flex-row items-center justify-between gap-4"
         style="background:rgba(30,15,65,.70);border:1px solid rgba(150,110,220,.20);">
      <div class="flex items-center gap-4">
        <div class="w-12 h-12 rounded-full flex items-center justify-center shrink-0"
             style="background:linear-gradient(135deg,#7c3aed,#c084fc);box-shadow:0 0 18px rgba(139,92,246,.45);">
          <i class="fa-solid fa-user-graduate text-white text-lg"></i>
        </div>
        <div>
          <p class="text-sm font-bold text-purple-100 tracking-wide">Sultan Nur Riduan</p>
          <p class="text-xs text-purple-400 mt-0.5"><i class="fa-solid fa-id-card mr-1 opacity-70"></i>NIM: 231220005</p>
          <p class="text-xs text-purple-400 mt-0.5"><i class="fa-solid fa-microchip mr-1 opacity-70"></i>Teknik Informatika</p>
        </div>
      </div>
      <div class="hidden sm:block h-10 w-px" style="background:rgba(150,110,220,.25)"></div>
      <div class="text-center sm:text-right">
        <p class="text-xs font-semibold text-violet-300 mb-1">
          <i class="fa-solid fa-book-open mr-1"></i>Kriptografi &amp; Keamanan Komputer
        </p>
        <p class="text-xs text-purple-500">Lembar Kerja Mahasiswa · Tugas 7</p>
        <p class="text-xs text-purple-600 mt-1">SSL Certificate Generator — RSA 2048-bit · SHA-256 · X.509</p>
      </div>
    </div>
  </div>
</footer>

<script>
// ── Toast ─────────────────────────────────────
function showToast(msg, isError = false) {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.className = isError ? 'show error-toast' : 'show';
  clearTimeout(t._timer);
  t._timer = setTimeout(() => { t.className = isError ? 'error-toast' : ''; }, 2200);
}

// ── Copy Helper — Clipboard API + execCommand fallback ──
function copyText(id) {
  const el = document.getElementById(id);
  if (!el) return;
  const text = (el.tagName === 'TEXTAREA' || el.tagName === 'INPUT') ? el.value : el.textContent.trim();

  if (navigator.clipboard && window.isSecureContext) {
    navigator.clipboard.writeText(text)
      .then(() => { showToast('✓ Tersalin ke clipboard!'); flashBtn(el); })
      .catch(() => fallbackCopy(text, el));
  } else {
    fallbackCopy(text, el);
  }
}

function fallbackCopy(text, el) {
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.style.cssText = 'position:fixed;top:-9999px;left:-9999px;opacity:0;';
  document.body.appendChild(ta);
  ta.focus(); ta.select(); ta.setSelectionRange(0, 99999);
  let ok = false;
  try { ok = document.execCommand('copy'); } catch(e){}
  document.body.removeChild(ta);
  if (ok) { showToast('✓ Tersalin ke clipboard!'); flashBtn(el); }
  else     { showToast('Gagal — silakan Ctrl+A lalu Ctrl+C manual.', true); }
}

function flashBtn(el) {
  const btn = el.closest('div')?.querySelector('.copy-btn');
  if (!btn) return;
  const orig = btn.innerHTML;
  btn.innerHTML = '<i class="fa-solid fa-check mr-1" style="color:#4ade80"></i><span style="color:#4ade80">Tersalin!</span>';
  setTimeout(() => btn.innerHTML = orig, 2000);
}
</script>
</body>
</html>
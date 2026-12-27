<?php
// کد نصب را قبل از آپلود عوض کنید (فقط برای ساخت اولین رمز)
const SETUP_CODE = 'CHANGE-ME';
$secure = !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';
session_set_cookie_params(['httponly'=>true,'samesite'=>'Strict','secure'=>$secure,'path'=>'/']);
session_start();
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
$dir = __DIR__.'/data';
if (!is_dir($dir)) mkdir($dir, 0750, true);
function out($d, $code=200){ http_response_code($code); echo json_encode($d, JSON_UNESCAPED_UNICODE); exit; }
function fail($m, $code=400){ out(['error'=>$m], $code); }
const GUARD = "<?php exit; ?>\n";
function load($n, $def){ global $dir; $f="$dir/$n.php"; if(!is_file($f)) return $def;
  $d=json_decode(substr(file_get_contents($f), strlen(GUARD)), true); if($d===null) fail('فایل داده خراب است',500); return $d; }
function store($n, $d){ global $dir; if(file_put_contents("$dir/$n.php", GUARD.json_encode($d, JSON_UNESCAPED_UNICODE), LOCK_EX)===false) fail('پوشهٔ data قابل نوشتن نیست',500); }
$lock = fopen("$dir/lock", 'c'); if($lock) flock($lock, LOCK_EX);
$auth = load('auth', null);
$posts = load('posts', [
 ['id'=>'s1','title'=>'پنل خورشیدی را چطور انتخاب کنیم؟','body'=>'اول مصرف ماهانهٔ برق را از روی قبض ببینید. سپس فضای بدون سایه را اندازه بگیرید.','at'=>time()*1000],
 ['id'=>'s2','title'=>'نگهداری از پنل خورشیدی','body'=>'گرد و غبار تولید را کم می‌کند. پنل را صبح زود با آب و پارچهٔ نرم تمیز کنید.','at'=>time()*1000-1]]);
$logged = $auth && ($_SESSION['h'] ?? '') === $auth['hash'];
$a = $_GET['a'] ?? '';
if ($a==='posts') out($posts);
if ($a==='status') out(['setup'=>!$auth, 'logged'=>$logged]);
if ($_SERVER['REQUEST_METHOD']!=='POST' || ($_SERVER['HTTP_X_REQ'] ?? '')!=='1') fail('درخواست نامعتبر', 405);
$in = json_decode(file_get_contents('php://input'), true) ?: [];
function s($k){ global $in; return is_string($in[$k] ?? null) ? $in[$k] : ''; }
function setpw($p){ if(strlen($p)<8) fail('رمز باید حداقل ۸ نویسه باشد'); $h=password_hash($p, PASSWORD_DEFAULT); store('auth',['hash'=>$h]); session_regenerate_id(true); $_SESSION['h']=$h; }
if ($a==='setup') {
  if ($auth) fail('رمز قبلاً ساخته شده', 403);
  if (SETUP_CODE==='CHANGE-ME') fail('اول SETUP_CODE را در api.php عوض کنید', 403);
  if (!hash_equals(SETUP_CODE, s('code'))) { sleep(2); fail('کد نصب نادرست است', 403); }
  setpw(s('pw')); out(['ok'=>true]);
}
if ($a==='login') {
  $ip = hash('sha256', $_SERVER['REMOTE_ADDR'] ?? ''); $tries = load('tries', []);
  $t = $tries[$ip] ?? [0,0]; if (time()-$t[1] > 900) $t=[0,0];
  if ($t[0]>=5) fail('تلاش زیاد؛ ۱۵ دقیقه بعد امتحان کنید', 429);
  if (!$auth || !password_verify(s('pw'), $auth['hash'])) { $tries[$ip]=[$t[0]+1,time()]; store('tries',$tries); fail('رمز نادرست است', 401); }
  unset($tries[$ip]); store('tries',$tries); session_regenerate_id(true); $_SESSION['h']=$auth['hash']; out(['ok'=>true]);
}
if (!$logged) fail('ابتدا وارد شوید', 401);
if ($a==='logout') { session_destroy(); out(['ok'=>true]); }
if ($a==='change') { if(!password_verify(s('old'), $auth['hash'])) fail('رمز فعلی نادرست است'); setpw(s('pw')); out(['ok'=>true]); }
if ($a==='save') {
  $title=trim(s('title')); $body=trim(s('body')); $id=s('id');
  if($title===''||$body==='') fail('عنوان و متن لازم است');
  $found=false; foreach($posts as &$p) if($p['id']===$id){ $p['title']=$title; $p['body']=$body; $found=true; } unset($p);
  if(!$found) array_unshift($posts, ['id'=>'p'.bin2hex(random_bytes(6)),'title'=>$title,'body'=>$body,'at'=>time()*1000]);
  store('posts',$posts); out(['ok'=>true]);
}
if ($a==='delete') { $id=s('id'); store('posts', array_values(array_filter($posts, fn($p)=>$p['id']!==$id))); out(['ok'=>true]); }
fail('ناشناخته', 404);

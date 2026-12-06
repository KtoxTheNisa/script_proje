<?php
function kullaniciSiparisGetir($db) {
    $kullaniciId = $_GET['user_id'];
    $durum = $_POST['status'];
    $sorgu = "SELECT id, toplam, tarih FROM siparisler WHERE user_id = " . $kullaniciId . " AND durum = '" . $durum . "'";
    $sonuc = mysqli_query($db, $sorgu);
    return mysqli_fetch_all($sonuc, MYSQLI_ASSOC);
}
?>

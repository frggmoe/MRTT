package com.mrtt.client.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.graphics.Bitmap
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Save
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.mrtt.client.AccountTransfer
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
internal fun AccountTransferDialog(
    onImported: () -> Unit,
    onDismiss: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var mode by remember { mutableStateOf("export") } // "export" | "import"
    var passphrase by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    var exportedLink by remember { mutableStateOf<String?>(null) }
    var exportedWire by remember { mutableStateOf<ByteArray?>(null) }
    var importLinkText by remember { mutableStateOf("") }
    var pendingFileBytes by remember { mutableStateOf<ByteArray?>(null) }
    var pendingFileName by remember { mutableStateOf<String?>(null) }

    val qrBitmap by produceState<Pair<String, Bitmap?>?>(null, exportedLink) {
        val link = exportedLink
        if (link != null) {
            value = link to withContext(Dispatchers.Default) { generateQrCode(link, 600) }
        } else {
            value = null
        }
    }

    val saveFileLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        val wire = exportedWire
        if (uri != null && wire != null) {
            runCatching {
                context.contentResolver.openOutputStream(uri)?.use { it.write(wire) }
            }.onSuccess {
                Toast.makeText(context, "Файл .rawacc сохранён", Toast.LENGTH_SHORT).show()
            }.onFailure {
                Toast.makeText(context, "Не удалось сохранить файл", Toast.LENGTH_SHORT).show()
            }
        }
    }

    val openFileLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            scope.launch {
                val bytes = withContext(Dispatchers.IO) {
                    runCatching { context.contentResolver.openInputStream(uri)?.use { it.readBytes() } }.getOrNull()
                }
                if (bytes == null || bytes.isEmpty()) {
                    error = "Не удалось прочитать файл"
                } else {
                    pendingFileBytes = bytes
                    pendingFileName = uri.lastPathSegment ?: "accounts.rawacc"
                    importLinkText = ""
                    error = null
                }
            }
        }
    }

    val scanQr = rememberQrScanner { scanned ->
        if (AccountTransfer.isTransferLink(scanned)) {
            importLinkText = scanned.trim()
            pendingFileBytes = null
            pendingFileName = null
            error = null
        } else {
            error = "QR-код не содержит привязку аккаунтов Rawline/MRTT"
        }
    }

    MrttDialog(
        onDismissRequest = onDismiss,
        title = {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    "Перенос VK и MAX",
                    fontWeight = FontWeight.Bold,
                    style = MaterialTheme.typography.titleLarge,
                    modifier = Modifier.weight(1f),
                )
                IconButton(onClick = onDismiss) { Icon(Icons.Default.Close, contentDescription = "Закрыть") }
            }
        },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Text(
                    "Совместимо с Rawline (ПК, Android, iOS) и MRTT.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(
                        selected = mode == "export",
                        onClick = { mode = "export"; error = null },
                        shape = CircleShape,
                        modifier = Modifier.weight(1f),
                        label = { Text("Экспорт") },
                    )
                    FilterChip(
                        selected = mode == "import",
                        onClick = { mode = "import"; error = null },
                        shape = CircleShape,
                        modifier = Modifier.weight(1f),
                        label = { Text("Импорт") },
                    )
                }

                SettingsField(
                    value = passphrase,
                    onValueChange = { passphrase = it; error = null },
                    label = if (mode == "export") "Пароль шифрования" else "Пароль расшифровки",
                    secret = true,
                )

                if (mode == "export") {
                    Button(
                        enabled = !busy && passphrase.isNotBlank(),
                        modifier = Modifier.fillMaxWidth(),
                        shape = CircleShape,
                        onClick = {
                            scope.launch {
                                busy = true
                                error = null
                                val res = withContext(Dispatchers.IO) {
                                    runCatching {
                                        val wire = AccountTransfer.exportWire(context, passphrase)
                                        val link = AccountTransfer.exportLink(context, passphrase)
                                        wire to link
                                    }
                                }
                                busy = false
                                res.onSuccess { (wire, link) ->
                                    exportedWire = wire
                                    exportedLink = link
                                }.onFailure {
                                    error = it.message ?: "Ошибка экспорта"
                                }
                            }
                        },
                    ) {
                        Text(if (busy) "Шифрование…" else "Сформировать ссылку и QR")
                    }

                    val link = exportedLink
                    if (link != null) {
                        val bmp = qrBitmap?.takeIf { it.first == link }?.second
                        if (bmp != null) {
                            Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                                Image(
                                    bmp.asImageBitmap(),
                                    contentDescription = "QR-код аккаунтов",
                                    modifier = Modifier
                                        .size(200.dp)
                                        .background(Color.White, RoundedCornerShape(14.dp))
                                        .padding(10.dp),
                                )
                            }
                        }
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedButton(
                                modifier = Modifier.weight(1f),
                                shape = CircleShape,
                                onClick = {
                                    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                    cm.setPrimaryClip(ClipData.newPlainText("Rawline Accounts", link))
                                    Toast.makeText(context, "Ссылка скопирована", Toast.LENGTH_SHORT).show()
                                },
                            ) {
                                Icon(Icons.Default.ContentCopy, null, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("Ссылка")
                            }
                            OutlinedButton(
                                modifier = Modifier.weight(1f),
                                shape = CircleShape,
                                onClick = { saveFileLauncher.launch("rawline-accounts.${AccountTransfer.FILE_EXTENSION}") },
                            ) {
                                Icon(Icons.Default.Save, null, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(6.dp))
                                Text(".rawacc")
                            }
                        }
                    }
                } else {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            modifier = Modifier.weight(1f),
                            shape = CircleShape,
                            onClick = { scanQr() },
                        ) {
                            Icon(Icons.Default.QrCodeScanner, null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("QR-код")
                        }
                        OutlinedButton(
                            modifier = Modifier.weight(1f),
                            shape = CircleShape,
                            onClick = { openFileLauncher.launch(arrayOf("*/*")) },
                        ) {
                            Text("Файл .rawacc")
                        }
                    }
                    if (pendingFileName != null) {
                        Text(
                            "Выбран файл: $pendingFileName",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.primary,
                        )
                    } else {
                        OutlinedTextField(
                            value = importLinkText,
                            onValueChange = { importLinkText = it; error = null },
                            label = { Text("Ссылка rawline-acc://v1/…") },
                            modifier = Modifier.fillMaxWidth(),
                            maxLines = 3,
                        )
                    }
                    Button(
                        enabled = !busy && passphrase.isNotBlank() && (pendingFileBytes != null || importLinkText.isNotBlank()),
                        modifier = Modifier.fillMaxWidth(),
                        shape = CircleShape,
                        onClick = {
                            scope.launch {
                                busy = true
                                error = null
                                val fileBytes = pendingFileBytes
                                val link = importLinkText
                                val res = withContext(Dispatchers.IO) {
                                    runCatching {
                                        if (fileBytes != null) AccountTransfer.importWire(context, fileBytes, passphrase)
                                        else AccountTransfer.importLink(context, link, passphrase)
                                    }
                                }
                                busy = false
                                res.onSuccess { (vk, max) ->
                                    Toast.makeText(
                                        context,
                                        "Импортировано: VK ($vk), MAX ($max)",
                                        Toast.LENGTH_LONG,
                                    ).show()
                                    onImported()
                                    onDismiss()
                                }.onFailure {
                                    error = it.message ?: "Ошибка импорта"
                                }
                            }
                        },
                    ) {
                        Text(if (busy) "Расшифровка…" else "Импортировать аккаунты")
                    }
                }

                if (!error.isNullOrBlank()) {
                    Text(
                        error!!,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
            }
        },
        confirmButton = {},
    )
}

@Composable
internal fun AccountTransferImportPassphraseDialog(
    link: String,
    onImported: () -> Unit,
    onDismiss: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var passphrase by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }

    MrttDialog(
        onDismissRequest = onDismiss,
        title = { Text("Импорт аккаунтов VK и MAX") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    "Введите пароль для расшифровки привязки Rawline/MRTT.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                SettingsField(passphrase, { passphrase = it; error = null }, "Пароль", secret = true)
                if (!error.isNullOrBlank()) {
                    Text(error!!, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                }
            }
        },
        confirmButton = {
            Button(
                enabled = !busy && passphrase.isNotBlank(),
                onClick = {
                    scope.launch {
                        busy = true
                        error = null
                        val res = withContext(Dispatchers.IO) {
                            runCatching { AccountTransfer.importLink(context, link, passphrase) }
                        }
                        busy = false
                        res.onSuccess { (vk, max) ->
                            Toast.makeText(context, "Импортировано: VK ($vk), MAX ($max)", Toast.LENGTH_LONG).show()
                            onImported()
                            onDismiss()
                        }.onFailure {
                            error = it.message ?: "Ошибка импорта"
                        }
                    }
                },
            ) { Text(if (busy) "Импорт…" else "Импортировать") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Отмена") } },
    )
}

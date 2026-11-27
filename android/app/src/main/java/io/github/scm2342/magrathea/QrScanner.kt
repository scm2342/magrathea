package io.github.scm2342.magrathea

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.LifecycleOwner
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.ReaderException
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/** Scans the QR code of a join text (MGJ1:, ADR-0039) with the back camera: CameraX and ZXing (Apache 2.0). */
@Composable
fun QrScanner(onResult: (String) -> Unit, onCancel: () -> Unit) {
    val context = LocalContext.current
    var granted by remember {
        mutableStateOf(ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED)
    }
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted = it }
    LaunchedEffect(Unit) { if (!granted) ask.launch(Manifest.permission.CAMERA) }
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        if (!granted) {
            Text("The app needs the camera to scan the QR code. You can also open the join file or paste the text.")
        } else {
            Text("Point the camera at the QR code of the join text.")
            val provider = remember { mutableStateOf<ProcessCameraProvider?>(null) }
            AndroidView(
                factory = { ctx -> PreviewView(ctx).also { bind(ctx, it, provider, onResult) } },
                modifier = Modifier.fillMaxWidth().aspectRatio(1f),
            )
            DisposableEffect(Unit) { onDispose { provider.value?.unbindAll() } }
        }
        OutlinedButton(onClick = onCancel) { Text("Cancel") }
    }
}

private fun bind(ctx: Context, view: PreviewView, holder: androidx.compose.runtime.MutableState<ProcessCameraProvider?>,
                 onResult: (String) -> Unit) {
    val future = ProcessCameraProvider.getInstance(ctx)
    future.addListener({
        val provider = future.get()
        holder.value = provider
        val preview = Preview.Builder().build().also { it.surfaceProvider = view.surfaceProvider }
        val analysis = ImageAnalysis.Builder().setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST).build()
        val reader = QRCodeReader()
        val done = AtomicBoolean(false)
        analysis.setAnalyzer(Executors.newSingleThreadExecutor()) { image ->
            val text = decode(reader, image)
            if (text != null && text.startsWith("MGJ1:") && done.compareAndSet(false, true)) {
                ContextCompat.getMainExecutor(ctx).execute { onResult(text) }
            }
        }
        provider.unbindAll()
        provider.bindToLifecycle(ctx as LifecycleOwner, CameraSelector.DEFAULT_BACK_CAMERA, preview, analysis)
    }, ContextCompat.getMainExecutor(ctx))
}

/** The luminance plane (Y) of the frame into ZXing. */
private fun decode(reader: QRCodeReader, image: ImageProxy): String? = try {
    val plane = image.planes[0]
    val buf = plane.buffer
    val data = ByteArray(buf.remaining()).also { buf.get(it) }
    val src = PlanarYUVLuminanceSource(data, plane.rowStride, image.height, 0, 0, image.width, image.height, false)
    reader.decode(BinaryBitmap(HybridBinarizer(src)), mapOf(DecodeHintType.TRY_HARDER to true)).text
} catch (e: ReaderException) {
    null
} finally {
    reader.reset()
    image.close()
}

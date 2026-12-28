package com.mrtt.client.ui

import android.animation.ValueAnimator
import android.os.PowerManager
import androidx.compose.foundation.layout.Spacer
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableDoubleStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.withTransform
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.sin
import kotlinx.coroutines.delay

/** Место снежинки в dp, радиус в dp и непрозрачность 0–255. */
internal data class Snowflake(val x: Float, val y: Float, val radius: Float, val alpha: Int)

internal fun snowflakeCount(widthDp: Float, heightDp: Float): Int = (widthDp * heightDp / 7000f).toInt().coerceIn(16, 60)

/** Доли золотого сечения раскладывают снежинки ровно без таблицы случайных чисел. */
private fun part(index: Int, step: Double): Float = ((index + 1) * step % 1.0).toFloat()

/** Высота по времени: снежинка входит сверху и уходит вниз на [margin] dp за край. Double: Float через часы сбивает плавность. */
private fun fall(start: Float, seconds: Double, speed: Float, heightDp: Float, margin: Float): Float {
    val path = heightDp + 2 * margin
    return ((start * path + seconds * speed) % path).toFloat() - margin
}

/** Место зависит только от времени. */
internal fun snowflake(index: Int, seconds: Double, widthDp: Float, heightDp: Float): Snowflake {
    fun part(step: Double) = part(index, step)
    val near = part(.7548776662)
    val y = fall(part(.5698402910), seconds, 9f + near * 20f, heightDp, 6f)
    val sway = sin(seconds * (.25f + part(.4142135624) * .4f) + index).toFloat() * (6f + near * 10f)
    return Snowflake(part(.6180339887) * widthDp + sway, y, .8f + near * 1.1f, 70 + (near * 110f).toInt())
}

/** Крупная шестилучевая снежинка: место и радиус в dp, поворот в градусах. */
internal data class SnowCrystal(val x: Float, val y: Float, val radius: Float, val angle: Float)

internal fun snowCrystalCount(widthDp: Float, heightDp: Float): Int = if (widthDp * heightDp < 450_000f) 2 else 3

internal fun snowCrystal(index: Int, seconds: Double, widthDp: Float, heightDp: Float): SnowCrystal {
    fun part(step: Double) = part(index, step)
    val sway = sin(seconds * (.2f + part(.3247179572) * .2f) + 2 * index).toFloat() * 18f
    return SnowCrystal(part(.6180339887) * widthDp + sway,
        fall(part(.5698402910), seconds, 13f + part(.4142135624) * 9f, heightDp, 20f),
        9f + part(.7548776662) * 4f,
        ((seconds * (if (index % 2 == 0) 7 else -9) + 40 * index) % 360).toFloat())
}

/** Снежинка с лучами длиной 1. */
private fun crystalPath() = Path().apply {
    for (arm in 0 until 6) {
        val turn = PI * arm / 3
        fun x(x: Double, y: Double) = (x * cos(turn) - y * sin(turn)).toFloat()
        fun y(x: Double, y: Double) = (x * sin(turn) + y * cos(turn)).toFloat()
        fun line(fromX: Double, fromY: Double, toX: Double, toY: Double) {
            moveTo(x(fromX, fromY), y(fromX, fromY))
            lineTo(x(toX, toY), y(toX, toY))
        }
        line(.0, .0, .0, -1.0)
        for ((from, size) in listOf(.45 to .3, .72 to .2)) for (side in listOf(-1, 1)) {
            line(.0, -from, side * size * .8, -from - size * .6)
        }
    }
}

/**
 * Снег палитры «Зима» поверх экрана, на частоте экрана. Касаний не принимает, TalkBack его не видит. В фоне остановлен; при выключенных
 * анимациях и в энергосбережении снежинки стоят на месте.
 */
@Composable
internal fun WinterSnow(modifier: Modifier = Modifier) {
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    val power = LocalContext.current.getSystemService(PowerManager::class.java)
    var seconds by remember { mutableDoubleStateOf(0.0) }
    val crystal = remember { crystalPath() }
    LaunchedEffect(lifecycle) {
        lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            var last = 0L
            var checked = 0L
            while (true) {
                val now = withFrameNanos { it }
                if (now - checked >= 2_000_000_000L) { // энергосбережение могут включить и при открытом приложении
                    checked = now
                    if (power?.isPowerSaveMode == true || !ValueAnimator.areAnimatorsEnabled()) {
                        last = 0L
                        checked = 0L
                        delay(2_000)
                        continue
                    }
                }
                if (last != 0L) seconds += (now - last).coerceIn(0L, 100_000_000L) / 1e9
                last = now
            }
        }
    }
    Spacer(modifier.drawBehind {
        val unit = 1.dp.toPx()
        val width = size.width / unit
        val height = size.height / unit
        if (width <= 0f || height <= 0f) return@drawBehind
        repeat(snowflakeCount(width, height)) {
            val flake = snowflake(it, seconds, width, height)
            drawCircle(Color(225, 232, 255, flake.alpha), flake.radius * unit, Offset(flake.x * unit, flake.y * unit))
        }
        repeat(snowCrystalCount(width, height)) {
            val flake = snowCrystal(it, seconds, width, height)
            withTransform({
                translate(flake.x * unit, flake.y * unit)
                rotate(flake.angle, Offset.Zero)
                scale(flake.radius * unit, flake.radius * unit, Offset.Zero)
            }) {
                drawPath(crystal, Color(225, 232, 255, 120), style = Stroke(1.2f / flake.radius, cap = StrokeCap.Round))
            }
        }
    })
}

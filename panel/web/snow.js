// The winter palette's snow, the same as in the app (WinterSnow.kt): over the page, out of the way of clicks and screen
// readers, at the rate of the screen. A hidden tab stops it, and with reduced motion the flakes stand still.
let canvas = null;
let seconds = 0;
let last = 0;
let request = 0;

const part = (index, step) => (index + 1) * step % 1;

// A six-armed snowflake with arms one unit long.
const crystal = new Path2D();
for (let arm = 0; arm < 6; arm++) {
  const turn = Math.PI * arm / 3;
  const point = (x, y) => [x * Math.cos(turn) - y * Math.sin(turn), x * Math.sin(turn) + y * Math.cos(turn)];
  const line = (from, to) => { crystal.moveTo(...point(...from)); crystal.lineTo(...point(...to)); };
  line([0, 0], [0, -1]);
  for (const [from, size] of [[.45, .3], [.72, .2]]) {
    for (const side of [-1, 1]) line([0, -from], [side * size * .8, -from - size * .6]);
  }
}

function draw() {
  const width = innerWidth;
  const height = innerHeight;
  const scale = devicePixelRatio || 1;
  const pixels = [Math.round(width * scale), Math.round(height * scale)];
  if (canvas.width !== pixels[0] || canvas.height !== pixels[1]) [canvas.width, canvas.height] = pixels;
  const context = canvas.getContext('2d');
  context.setTransform(scale, 0, 0, scale, 0, 0);
  context.clearRect(0, 0, width, height);
  const count = Math.min(60, Math.max(16, Math.floor(width * height / 7000)));
  for (let index = 0; index < count; index++) {
    const near = part(index, .7548776662);
    const y = (part(index, .5698402910) * (height + 12) + seconds * (9 + near * 20)) % (height + 12) - 6;
    const sway = Math.sin(seconds * (.25 + part(index, .4142135624) * .4) + index) * (6 + near * 10);
    context.fillStyle = `rgb(225 232 255 / ${(70 + near * 110) / 255})`;
    context.beginPath();
    context.arc(part(index, .6180339887) * width + sway, y, .8 + near * 1.1, 0, 2 * Math.PI);
    context.fill();
  }
  context.strokeStyle = `rgb(225 232 255 / ${120 / 255})`;
  context.lineCap = 'round';
  for (let index = 0; index < (width * height < 450000 ? 2 : 3); index++) {
    const radius = 9 + part(index, .7548776662) * 4;
    const y = (part(index, .5698402910) * (height + 40) + seconds * (13 + part(index, .4142135624) * 9)) % (height + 40) - 20;
    const sway = Math.sin(seconds * (.2 + part(index, .3247179572) * .2) + 2 * index) * 18;
    context.save();
    context.translate(part(index, .6180339887) * width + sway, y);
    context.rotate((seconds * (index % 2 ? -9 : 7) + 40 * index) * Math.PI / 180);
    context.scale(radius, radius);
    context.lineWidth = 1.2 / radius;
    context.stroke(crystal);
    context.restore();
  }
}

function frame(now) {
  if (!matchMedia('(prefers-reduced-motion: reduce)').matches) seconds += Math.min(now - last, 100) / 1000;
  last = now;
  draw();
  request = requestAnimationFrame(frame); // a hidden tab gets no frames
}

export function letItSnow(on) {
  if (on === !!canvas) return;
  if (!on) {
    cancelAnimationFrame(request);
    canvas.remove();
    canvas = null;
    return;
  }
  canvas = document.createElement('canvas');
  canvas.className = 'snow';
  canvas.setAttribute('aria-hidden', 'true');
  document.documentElement.append(canvas);
  draw();
  request = requestAnimationFrame(frame);
}

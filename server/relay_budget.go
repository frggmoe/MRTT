package main

// Такой же файл есть в go_client: это другой модуль Go.

// Relay пропускает через одно выделение ограниченный объём, а залп сверх него
// срезает подряд, даже когда в среднем до предела далеко. TCP принимает такой
// срез за затор и сбавляет скорость. Поэтому пакеты идут в один поток, пока у
// него есть бюджет, а дальше в тот, у которого бюджета больше. Это только
// выбор: пакет никогда не ждёт бюджета, и relay без предела работает на полной
// скорости.
const (
	relayBudgetPerMS = 253       // байт: 247 КиБ/с, немного ниже предела relay
	relayBudgetDepth = 16 * 1024 // байт подряд в один поток
	// relayOverhead — сколько relay считает сверх пакета: DTLS, RTP и заголовки TURN.
	relayOverhead = 90
)

// relayBudget — бюджет одного потока. Уходит и в минус, чтобы при общей
// перегрузке потоки сменяли друг друга.
type relayBudget struct {
	bytes int64
	at    int64 // мс, когда bytes посчитан
}

func (b *relayBudget) left(now int64) int64 {
	if b.at == 0 {
		b.bytes = relayBudgetDepth
	} else {
		b.bytes = min(relayBudgetDepth, b.bytes+max(0, now-b.at)*relayBudgetPerMS)
	}
	b.at = now
	return b.bytes
}

func (b *relayBudget) spend(now int64, size int) {
	b.bytes = max(-relayBudgetDepth, b.left(now)-int64(size)-relayOverhead)
}

// covers — хватит ли бюджета на пакет.
func (b *relayBudget) covers(now int64, size int) bool {
	return b.left(now) >= int64(size)+relayOverhead
}

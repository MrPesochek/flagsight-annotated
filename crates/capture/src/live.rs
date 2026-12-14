//! Живой захват пакетов с сетевого интерфейса через libpcap.
//!
//! libpcap — C-библиотека (на ней построены tcpdump и Wireshark); крейт `pcap` — безопасная
//! обёртка над ней. Весь `unsafe` и FFI находятся внутри обёртки, в нашем коде их нет (лекция
//! 13). Именно поэтому модуль спрятан за feature `live`: для сборки нужны системные заголовки
//! libpcap-dev, а для запуска — права root или capability CAP_NET_RAW.
//!
//! Главная сложность — корректная остановка по Ctrl-C: поток захвата не должен «зависнуть» в
//! ожидании пакета, который никогда не придёт.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use flagsight_proto::{LinkType, Timestamp};
use pcap::{Active, Capture, Device};

use crate::{CaptureError, RawPacket};

// Таймаут чтения libpcap и пауза между опросами, когда пакетов нет. Они определяют, как быстро
// захват заметит флаг остановки.
const READ_TIMEOUT_MS: i32 = 100;
const IDLE_SLEEP: Duration = Duration::from_millis(20);

// `Capture<Active>` — пример паттерна typestate в крейте pcap: состояние захвата (Inactive —
// настраивается, Active — открыт) закодировано параметром типа, поэтому нельзя читать пакеты из
// неоткрытого захвата — это ошибка компиляции.
//
// `stop: Arc<AtomicBool>` — флаг остановки, общий с обработчиком Ctrl-C. Arc — счётчик ссылок,
// безопасный для потоков: у флага несколько владельцев (main, обработчик сигнала, этот захват), и
// он живёт, пока жив хоть один (лекция 7; лонгрид 11 «Счётчик внутри значения: устройство Rc,
// цена Arc»). AtomicBool — булево значение, которое можно читать и менять из разных потоков через
// `&self` без Mutex (лекция 14, атомики). Обычный `bool` за Arc менять нельзя: Arc даёт только
// общий (неизменяемый) доступ (лонгрид 10 «Общий доступ и изменяемость»).
pub struct LiveCapture {
    capture: Capture<Active>,
    link: LinkType,
    stop: Arc<AtomicBool>,
}

impl LiveCapture {
    // `filter: Option<&str>` — необязательный BPF-фильтр (синтаксис tcpdump: "tcp port 80").
    // Фильтрация выполняется в ядре, лишние пакеты до программы не доходят.
    pub fn open(
        interface: &str,
        filter: Option<&str>,
        stop: Arc<AtomicBool>,
    ) -> Result<Self, CaptureError> {
        // Паттерн builder: цепочка настроек, каждая возвращает изменённый объект. promisc —
        // принимать и чужие кадры; snaplen 65535 — не обрезать пакеты; immediate_mode — отдавать
        // пакет сразу, не копя в буфере ядра; setnonblock — чтение не блокируется, если пакетов
        // нет. Каждый `?` превращает pcap::Error в CaptureError::Live через `#[from]`.
        let mut capture = Capture::from_device(interface)?
            .promisc(true)
            .snaplen(65535)
            .timeout(READ_TIMEOUT_MS)
            .immediate_mode(true)
            .open()?
            .setnonblock()?;
        if let Some(filter) = filter {
            capture.filter(filter, true)?;
        }
        // Тип канального уровня интерфейса: Ethernet для eth0, Linux SLL для `any`.
        let dlt = capture.get_datalink().0;
        // Цепочка без единого unwrap: i32 -> u32 с проверкой (try_from, отрицательное даст Err),
        // `.ok()` переводит в Option, `and_then` применяет функцию, которая сама возвращает
        // Option, `ok_or` превращает None в ошибку. В тексте ошибки `dlt as u32` — здесь `as`
        // нужен только для печати числа.
        let link = u32::try_from(dlt)
            .ok()
            .and_then(LinkType::from_dlt)
            .ok_or(CaptureError::UnsupportedLinkType(dlt as u32))?;
        Ok(Self {
            capture,
            link,
            stop,
        })
    }

    // Список имён интерфейсов для команды `flagsight interfaces`.
    pub fn interfaces() -> Result<Vec<String>, CaptureError> {
        Ok(Device::list()?.into_iter().map(|d| d.name).collect())
    }
}

// Живой захват — тоже итератор, но потенциально бесконечный: next() возвращает None только после
// Ctrl-C.
impl Iterator for LiveCapture {
    type Item = Result<RawPacket, CaptureError>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            // Проверяем флаг остановки перед каждой попыткой чтения. Ordering::Relaxed — самый
            // слабый (и дешёвый) режим: нам нужно лишь когда-нибудь увидеть true, порядок
            // относительно других операций с памятью неважен.
            if self.stop.load(Ordering::Relaxed) {
                return None;
            }
            match self.capture.next_packet() {
                Ok(packet) => {
                    // Поля времени в libpcap знаковые (C-тип time_t); try_from с запасным нулём
                    // вместо `as`, который превратил бы отрицательное число в огромное.
                    let secs = u64::try_from(packet.header.ts.tv_sec).unwrap_or(0);
                    let micros = u64::try_from(packet.header.ts.tv_usec).unwrap_or(0);
                    return Some(Ok(RawPacket {
                        ts: Timestamp::from_parts(secs, micros),
                        link: self.link,
                        // Обязательная копия: `packet.data` — срез внутреннего буфера libpcap,
                        // который будет перезаписан следующим пакетом. Borrow checker не дал бы
                        // вернуть его из next(): он заимствует `self.capture`.
                        data: packet.data.to_vec(),
                        orig_len: packet.header.len,
                    }));
                }
                // Пакетов пока нет: короткий сон и новый круг цикла, на котором снова проверится
                // флаг остановки. Так поток не крутится впустую и при этом реагирует на Ctrl-C за
                // десятки миллисекунд.
                Err(pcap::Error::TimeoutExpired) => thread::sleep(IDLE_SLEEP),
                Err(pcap::Error::NoMorePackets) => return None,
                // Любая другая ошибка отдаётся потребителю как элемент итератора.
                Err(e) => return Some(Err(e.into())),
            }
        }
    }
}

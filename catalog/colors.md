# Цветовая семантика

Цвет — канал различения, а не словарь с единственным переводом. Все HEX в SVG принадлежат нашей схеме; оригинальные значения не измерены.

| Цвет | Документированный случай / пример | Статус | Ограничение | Источник |
|---|---|---|---|---|
| Красный | Урон/berserk в DOOM; запрет строительства Rust | source-confirmed | Здоровье, враг, запрещённое действие и внимание — различные значения; красный не универсальное «плохо». | [DOOM: st_stuff.c](https://github.com/id-Software/DOOM/blob/master/linuxdoom-1.10/st_stuff.c); [Seismic Shift](https://rust.facepunch.com/news/seismicshift?category=devblog) |
| Зелёный | Защитный костюм DOOM; Set item в Diablo II | source-confirmed | В других контекстах может означать poison, союзника, здоровье, растительный элемент. | [DOOM: st_stuff.c](https://github.com/id-Software/DOOM/blob/master/linuxdoom-1.10/st_stuff.c); [The Arreat Summit: Controls](https://classic.battle.net/diablo2exp/basics/controls.shtml) |
| Жёлтый | Горячая клавиша StarCraft; Rare item Diablo II | source-confirmed | Отличать клавишу, категорию предмета и предупреждение. | [StarCraft: Hot Keys and Special Commands](https://classic.battle.net/scc/gs/control.shtml); [The Arreat Summit: Items](https://classic.battle.net/diablo2exp/items/) |
| Золотой | Unique item в Diablo II | source-confirmed | Золото как цвет не всегда валюта или максимальная сила. | [The Arreat Summit: Controls](https://classic.battle.net/diablo2exp/basics/controls.shtml) |
| Оранжевый | Crafted item в Diablo II | source-confirmed | Не переносить оранжевую редкость между играми автоматически. | [The Arreat Summit: Controls](https://classic.battle.net/diablo2exp/basics/controls.shtml) |
| Серый | Socketed / Ethereal item в Diablo II; неактивная вкладка оружия | source-confirmed | Неактивность и категория предмета — разные функции. | [The Arreat Summit: Controls](https://classic.battle.net/diablo2exp/basics/controls.shtml) |
| Белый | Normal item в Diablo II | source-confirmed | Нейтральный цвет может быть выбранным состоянием в другом UI. | [The Arreat Summit: Controls](https://classic.battle.net/diablo2exp/basics/controls.shtml) |
| Синий / фиолетовый | Magic item: источник использует и Violet, и blue | source-conflict | Сохранено расхождение названий; HEX не определён без измерения оригинала. | [The Arreat Summit: Items](https://classic.battle.net/diablo2exp/items/); [The Arreat Summit: Controls](https://classic.battle.net/diablo2exp/basics/controls.shtml) |
| Голубой | Пример палитры для льда/воздуха/дружеской сущности | vi-interpretation | Точное соответствие игровым элементам не подтверждено этой статьёй. | [Genshin Impact hits PS4 this fall](https://blog.playstation.com/2020/08/06/genshin-impact-hits-ps4-this-fall/) |
| Бирюзовый | Условная палитра схемы Anemo | vi-interpretation | Цвет схемы не извлечён из ассета Genshin. | [Genshin Impact hits PS4 this fall](https://blog.playstation.com/2020/08/06/genshin-impact-hits-ps4-this-fall/) |

Для доступности дублировать цвет формой, числом, текстом или паттерном. Основание: [Understanding SC 1.4.1: Use of Color](https://www.w3.org/WAI/WCAG22/Understanding/use-of-color.html). Применение этого веб-принципа к игровым UI — методическое предложение; это не заявление о соответствии игр WCAG.

# Teamfight Tactics: PC

Жанр: **autobattler**. Период: Patch 13.5, 2023; сравнительный случай. Платформа: PC; фаза подготовки.

## Подтверждено источниками

- В patch 13.5 Riot переносит Team Planner с мобильной версии на PC. Источник: [Teamfight Tactics patch 13.5 notes](https://teamfighttactics.leagueoflegends.com/en-us/news/game-updates/teamfight-tactics-patch-13-5-notes/).

## Раскладка и элементы

![Схема Teamfight Tactics: PC; не скриншот](../assets/layouts/tft-desktop.svg)

- Рабочая схема: поле в центре, резерв перед нижним магазином; список игроков сбоку.

| Зона схемы | Символы | Статус положения |
|---|---|---|
| 1. Поле | board-cell, party | vi-interpretation |
| 2. Резерв | party | vi-interpretation |
| 3. Магазин / экономика | currency, reroll, rarity-star | vi-interpretation |
| 4. Игроки | resource-bar | vi-interpretation |

**Все численные координаты условны.** «Source-confirmed» у зоны означает только подтверждённое текстом направление/сторону, не точные размеры.

## Рабочая VI-интерпретация

Магазин, резерв и поле — три состояния одной сущности. Перетаскивание меняет её роль, не обязательно изображение.

## Символы для сравнения

- [Часы](../catalog/symbols.md#timer): Время до события.
- [Замок](../catalog/symbols.md#lock): Недоступно; либо сохранено от изменения.
- [Монета](../catalog/symbols.md#currency): Экономический ресурс.
- [Звезда редкости](../catalog/symbols.md#rarity-star): Категория редкости или уровень.
- [Повторный выбор](../catalog/symbols.md#reroll): Обновление набора предложений.
- [Ячейка поля](../catalog/symbols.md#board-cell): Допустимая позиция.

## Ограничения

Десктопные размеры/позиции и правила текущего набора требуют фиксации.

Это не полный разбор всех экранов игры и не утверждение о текущем интерфейсе.

## Источники

- [Teamfight Tactics patch 13.5 notes](https://teamfighttactics.leagueoflegends.com/en-us/news/game-updates/teamfight-tactics-patch-13-5-notes/) — 2023-03-07; patch 13.5; доступ: read.
- [Teamfight Tactics Mobile Update](https://teamfighttactics.leagueoflegends.com/en-gb/news/riot-games/teamfight-tactics-mobile-update/) — 2020-02-06; историческая beta; доступ: read.

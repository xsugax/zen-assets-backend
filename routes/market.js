/* ════════════════════════════════════════════════════════════
   routes/market.js — Live real-world market quotes and candles
   Crypto: Binance public REST
   Stocks, forex, commodities, indices, ETFs, USDT: Yahoo Finance
════════════════════════════════════════════════════════════ */

const express = require('express');
const router = express.Router();

const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36';
const QUOTE_TTL_MS = 8000;
const QUOTE_DEADLINE_MS = 6000;
const KLINE_TTL_MS = 8000;

const ASSETS = [
  { id: 'BTC', source: 'binance', pair: 'BTCUSDT' },
  { id: 'ETH', source: 'binance', pair: 'ETHUSDT' },
  { id: 'SOL', source: 'binance', pair: 'SOLUSDT' },
  { id: 'BNB', source: 'binance', pair: 'BNBUSDT' },
  { id: 'XRP', source: 'binance', pair: 'XRPUSDT' },
  { id: 'ADA', source: 'binance', pair: 'ADAUSDT' },
  { id: 'AVAX', source: 'binance', pair: 'AVAXUSDT' },
  { id: 'LINK', source: 'binance', pair: 'LINKUSDT' },
  { id: 'DOGE', source: 'binance', pair: 'DOGEUSDT' },
  { id: 'TRON', source: 'binance', pair: 'TRXUSDT' },
  { id: 'MATIC', source: 'binance', pair: 'POLUSDT' },
  { id: 'UNI', source: 'binance', pair: 'UNIUSDT' },
  { id: 'AAVE', source: 'binance', pair: 'AAVEUSDT' },
  { id: 'USDT', source: 'yahoo', yahoo: 'USDT-USD' },
  { id: 'AAPL', source: 'yahoo', yahoo: 'AAPL' },
  { id: 'TSLA', source: 'yahoo', yahoo: 'TSLA' },
  { id: 'NVDA', source: 'yahoo', yahoo: 'NVDA' },
  { id: 'MSFT', source: 'yahoo', yahoo: 'MSFT' },
  { id: 'AMZN', source: 'yahoo', yahoo: 'AMZN' },
  { id: 'META', source: 'yahoo', yahoo: 'META' },
  { id: 'GOOGL', source: 'yahoo', yahoo: 'GOOGL' },
  { id: 'EURUSD', source: 'yahoo', yahoo: 'EURUSD=X' },
  { id: 'GBPUSD', source: 'yahoo', yahoo: 'GBPUSD=X' },
  { id: 'USDJPY', source: 'yahoo', yahoo: 'JPY=X' },
  { id: 'GOLD', source: 'yahoo', yahoo: 'GC=F' },
  { id: 'SILVER', source: 'yahoo', yahoo: 'SI=F' },
  { id: 'OIL', source: 'yahoo', yahoo: 'CL=F' },
  { id: 'SPX', source: 'yahoo', yahoo: '^GSPC' },
  { id: 'NDX', source: 'yahoo', yahoo: '^NDX' },
  { id: 'DJI', source: 'yahoo', yahoo: '^DJI' },
  { id: 'SPY', source: 'yahoo', yahoo: 'SPY' },
  { id: 'QQQ', source: 'yahoo', yahoo: 'QQQ' },
  { id: 'IWM', source: 'yahoo', yahoo: 'IWM' },
  { id: 'DIA', source: 'yahoo', yahoo: 'DIA' },
  { id: 'GLD', source: 'yahoo', yahoo: 'GLD' },
  { id: 'VTI', source: 'yahoo', yahoo: 'VTI' },
  { id: 'EEM', source: 'yahoo', yahoo: 'EEM' },
  { id: 'ARKK', source: 'yahoo', yahoo: 'ARKK' },
];

const BY_ID = Object.fromEntries(ASSETS.map((asset) => [asset.id, asset]));
const BINANCE_HOSTS = [
  'https://data-api.binance.vision',
  'https://api1.binance.com',
  'https://api.binance.com',
];

let quoteCache = { ts: 0, quotes: [] };
let quoteInflight = null;

const klineCache = new Map();

function num(value) {
  const n = Number(value);
  return Number.isFinite(n) ? n : null;
}

async function fetchJson(url, timeoutMs) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs || 8000);
  try {
    const res = await fetch(url, {
      signal: ctrl.signal,
      headers: { 'User-Agent': UA, Accept: 'application/json' },
    });
    if (!res.ok) throw new Error('HTTP ' + res.status);
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}

async function fetchBinance(path) {
  let lastErr = null;
  for (const host of BINANCE_HOSTS) {
    try {
      return await fetchJson(host + '/api/v3' + path, 7000);
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr || new Error('Binance unavailable');
}

async function fetchYahooChart(yahooSymbol, interval, range) {
  const url = 'https://query1.finance.yahoo.com/v8/finance/chart/'
    + encodeURIComponent(yahooSymbol)
    + '?interval=' + encodeURIComponent(interval)
    + '&range=' + encodeURIComponent(range)
    + '&includePrePost=false';
  const data = await fetchJson(url, 8000);
  const result = data && data.chart && data.chart.result && data.chart.result[0];
  if (!result) throw new Error('Yahoo chart empty for ' + yahooSymbol);
  return result;
}

function quoteFromBinance(asset, tick) {
  const price = num(tick.lastPrice);
  if (price == null) return null;
  return {
    id: asset.id,
    price,
    open: num(tick.openPrice),
    high24h: num(tick.highPrice),
    low24h: num(tick.lowPrice),
    vol24h: num(tick.quoteVolume) || num(tick.volume),
    chg24h: num(tick.priceChange),
    pct24h: num(tick.priceChangePercent),
    bid: num(tick.bidPrice),
    ask: num(tick.askPrice),
    source: 'binance',
    ts: Date.now(),
  };
}

function quoteFromYahoo(asset, result) {
  const meta = result.meta || {};
  const price = num(meta.regularMarketPrice);
  if (price == null) return null;
  const prev = num(meta.chartPreviousClose) || num(meta.previousClose) || price;
  const chg = price - prev;
  return {
    id: asset.id,
    price,
    open: num(meta.regularMarketOpen) || prev,
    high24h: num(meta.regularMarketDayHigh) || price,
    low24h: num(meta.regularMarketDayLow) || price,
    vol24h: num(meta.regularMarketVolume) || 0,
    chg24h: chg,
    pct24h: prev ? (chg / prev) * 100 : 0,
    bid: price,
    ask: price,
    source: 'yahoo',
    ts: Date.now(),
  };
}

async function mapPool(items, limit, worker) {
  const out = new Array(items.length);
  let next = 0;
  async function run() {
    while (next < items.length) {
      const i = next++;
      out[i] = await worker(items[i], i);
    }
  }
  const runners = [];
  for (let i = 0; i < Math.min(limit, items.length); i++) runners.push(run());
  await Promise.all(runners);
  return out;
}

async function loadQuotes() {
  const crypto = ASSETS.filter((asset) => asset.source === 'binance');
  const yahoo = ASSETS.filter((asset) => asset.source === 'yahoo');
  const quotes = [];

  try {
    const symbols = encodeURIComponent(JSON.stringify(crypto.map((asset) => asset.pair)));
    const ticks = await fetchBinance('/ticker/24hr?symbols=' + symbols);
    const byPair = {};
    (Array.isArray(ticks) ? ticks : []).forEach((tick) => { byPair[tick.symbol] = tick; });
    crypto.forEach((asset) => {
      const quote = byPair[asset.pair] ? quoteFromBinance(asset, byPair[asset.pair]) : null;
      if (quote) quotes.push(quote);
    });
  } catch (err) {
    console.warn('[MARKET] Binance quotes failed:', err.message);
  }

  const yahooQuotes = await mapPool(yahoo, 8, async (asset) => {
    try {
      const result = await fetchYahooChart(asset.yahoo, '1m', '1d');
      return quoteFromYahoo(asset, result);
    } catch (err) {
      console.warn('[MARKET] Yahoo quote failed for', asset.id, err.message);
      return null;
    }
  });
  yahooQuotes.forEach((quote) => { if (quote) quotes.push(quote); });
  return quotes;
}

async function getQuotes() {
  const age = Date.now() - quoteCache.ts;
  const fresh = quoteCache.quotes.length && age < QUOTE_TTL_MS;
  if (fresh) return quoteCache.quotes;
  if (quoteInflight && Date.now() - quoteInflight.started < QUOTE_DEADLINE_MS) {
    if (quoteCache.quotes.length) return quoteCache.quotes;
    return quoteInflight.promise;
  }
  const started = Date.now();
  let timer;
  const promise = Promise.race([
    loadQuotes(),
    new Promise((resolve) => {
      timer = setTimeout(() => resolve(null), QUOTE_DEADLINE_MS);
    }),
  ]).then((quotes) => {
    clearTimeout(timer);
    const used = Array.isArray(quotes) && quotes.length ? quotes : quoteCache.quotes;
    if (used.length) quoteCache = { ts: Date.now(), quotes: used };
    return used;
  }).finally(() => {
    if (quoteInflight && quoteInflight.promise === promise) quoteInflight = null;
  });
  quoteInflight = { started, promise };
  if (quoteCache.quotes.length) return quoteCache.quotes;
  return promise;
}

function yahooInterval(interval) {
  const map = {
    '1m': { interval: '1m', range: '1d' },
    '3m': { interval: '5m', range: '5d' },
    '5m': { interval: '5m', range: '5d' },
    '15m': { interval: '15m', range: '5d' },
    '30m': { interval: '30m', range: '1mo' },
    '1h': { interval: '1h', range: '1mo' },
    '2h': { interval: '1h', range: '3mo' },
    '4h': { interval: '1h', range: '3mo' },
    '1d': { interval: '1d', range: '1y' },
    '1w': { interval: '1wk', range: '5y' },
  };
  return map[interval] || map['1h'];
}

function aggregateCandles(candles, factor) {
  const out = [];
  for (let i = 0; i < candles.length; i += factor) {
    const group = candles.slice(i, i + factor);
    if (!group.length) continue;
    out.push({
      t: group[0].t,
      o: group[0].o,
      h: Math.max.apply(null, group.map((c) => c.h)),
      l: Math.min.apply(null, group.map((c) => c.l)),
      c: group[group.length - 1].c,
      v: group.reduce((sum, c) => sum + (c.v || 0), 0),
    });
  }
  return out;
}

async function loadKlines(asset, interval, limit) {
  if (asset.source === 'binance') {
    const valid = ['1m', '3m', '5m', '15m', '30m', '1h', '2h', '4h', '6h', '8h', '12h', '1d', '3d', '1w', '1M'];
    const tf = valid.includes(interval) ? interval : '1h';
    const rows = await fetchBinance('/klines?symbol=' + asset.pair + '&interval=' + tf + '&limit=' + limit);
    return (Array.isArray(rows) ? rows : []).map((k) => ({
      t: k[0], o: +k[1], h: +k[2], l: +k[3], c: +k[4], v: +k[5],
    })).filter((c) => c.c > 0);
  }

  const cfg = yahooInterval(interval);
  const result = await fetchYahooChart(asset.yahoo, cfg.interval, cfg.range);
  const ts = result.timestamp || [];
  const q = result.indicators && result.indicators.quote && result.indicators.quote[0];
  if (!q) return [];
  let candles = [];
  for (let i = 0; i < ts.length; i++) {
    if (q.close[i] == null) continue;
    candles.push({
      t: ts[i] * 1000,
      o: q.open[i] != null ? q.open[i] : q.close[i],
      h: q.high[i] != null ? q.high[i] : q.close[i],
      l: q.low[i] != null ? q.low[i] : q.close[i],
      c: q.close[i],
      v: q.volume[i] || 0,
    });
  }
  if (interval === '4h' && cfg.interval === '1h') candles = aggregateCandles(candles, 4);
  if (interval === '2h' && cfg.interval === '1h') candles = aggregateCandles(candles, 2);
  if (candles.length > limit) candles = candles.slice(-limit);
  return candles;
}

router.get('/quotes', async (req, res) => {
  try {
    const quotes = await getQuotes();
    res.json({
      ok: quotes.length > 0,
      ts: Date.now(),
      count: quotes.length,
      expected: ASSETS.length,
      quotes,
    });
  } catch (err) {
    res.status(502).json({ ok: false, error: 'Live quotes unavailable' });
  }
});

router.get('/quote/:symbol', async (req, res) => {
  try {
    const id = String(req.params.symbol || '').toUpperCase();
    const quotes = await getQuotes();
    const quote = quotes.find((row) => row.id === id);
    if (!quote) return res.status(404).json({ ok: false, error: 'No live quote for ' + id });
    res.json({ ok: true, quote });
  } catch (err) {
    res.status(502).json({ ok: false, error: 'Live quote unavailable' });
  }
});

router.get('/klines', async (req, res) => {
  try {
    const id = String(req.query.symbol || '').toUpperCase();
    const asset = BY_ID[id];
    if (!asset) return res.status(404).json({ ok: false, error: 'Unknown symbol' });
    const interval = String(req.query.interval || '1h');
    const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 120, 5), 500);
    const key = id + '|' + interval + '|' + limit;
    const cached = klineCache.get(key);
    if (cached && Date.now() - cached.ts < KLINE_TTL_MS) {
      return res.json({ ok: true, symbol: id, interval, candles: cached.candles, source: asset.source });
    }
    const candles = await loadKlines(asset, interval, limit);
    if (!candles.length) return res.status(502).json({ ok: false, error: 'No live candles' });
    klineCache.set(key, { ts: Date.now(), candles });
    res.json({ ok: true, symbol: id, interval, candles, source: asset.source });
  } catch (err) {
    res.status(502).json({ ok: false, error: 'Live candles unavailable' });
  }
});

router.get('/assets', (req, res) => {
  res.json({ ok: true, assets: ASSETS.map((asset) => asset.id) });
});

module.exports = router;

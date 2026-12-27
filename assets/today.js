// The date behind the Bitcoin anniversaries. `?date=2009-01-03` in the URL
// pretends it is that day, so an occasion can be checked on any other.

/** Now, or noon of the `date` in the URL when it holds a valid date. */
export function now() {
    const preview = new URLSearchParams(location.search).get("date");
    if (preview && /^\d{4}-\d{2}-\d{2}$/.test(preview)) {
        const day = new Date(`${preview}T12:00:00`);
        if (!Number.isNaN(day.getTime())) return day;
    }
    return new Date();
}

// Bitcoin's birthdays: the whitepaper (2008-10-31) and the genesis block
// (2009-01-03), by month and day.
const BITCOIN_DAYS = { "10-31": "whitepaper", "01-03": "genesis" };

/** Which Bitcoin anniversary `date` falls on, if any. */
export function bitcoinDay(date) {
    const month = String(date.getMonth() + 1).padStart(2, "0");
    const day = String(date.getDate()).padStart(2, "0");
    return BITCOIN_DAYS[`${month}-${day}`] ?? null;
}

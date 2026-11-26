import pkg from "pg";
import "dotenv/config";

const { Pool } = pkg;

// All times are UTC (connection time zone, and times read and written), so different time zones
// on the Node and database machines cannot shift code and link expiry.
pkg.defaults.parseInputDatesAsUTC = true;
pkg.types.setTypeParser(1114, (value) => new Date(`${value.replace(" ", "T")}Z`));

// Database environement 
export const db = new Pool({
    user: process.env.DB_USER,
    host: process.env.DB_HOST,
    database: process.env.DB_NAME,
    password: process.env.DB_PASSWORD,
    port: process.env.DB_PORT,
    // Do not wait forever for a connection, and cancel queries that run over 10 seconds.
    max: 10,
    connectionTimeoutMillis: 5000,
    idleTimeoutMillis: 30000,
    statement_timeout: 10000,
    options: "-c timezone=UTC",
})

// Without this handler, an error on an idle connection crashes the whole server.
db.on("error", (err) => {
    console.error("Unexpected database connection error:", err.message);
});

export const connectDB = () => {
    db.connect((err, client, release) => {
        if (err) {
            console.log("Error connecting to the database", err)
        } else {
            console.log("Database connection is successful")
            release(); // return the test connection to the pool
        }
    });
};


/* 
query model:
const name_of_query = {
    text: SQL QUERY,
    values: [variables to be entered]
}
const entry = await db.query(name_of_query);

example: 
const registerUser = {
    text: "INSERT INTO users(firstname, lastname, password, email, phonenum) VALUES($1, $2, $3, $4, $5) RETURNING userid",
    values: [fname, lname, hashedPassword, email, phone],
};
const newEntry = await db.query(registerUser);
*/
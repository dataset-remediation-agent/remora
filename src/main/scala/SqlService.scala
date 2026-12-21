import org.squeryl.{Session, SessionFactory}

object SqlService {
  def executeQuery(taintedSql: String): String = {
    // This endpoint supports literal projections, not client-defined SQL statements.
    val projection = "(?i)SELECT\\s+([+-]?[0-9]+(?:\\s*,\\s*[+-]?[0-9]+)*)\\s*;?".r
    val values = taintedSql.trim match {
      case projection(columns) => columns.split(",").map(value => new java.math.BigDecimal(value.trim))
      case _ => throw new java.sql.SQLException("Only SELECT queries over integer literals are supported")
    }
    val session = SessionFactory.newSession
    session.bindToCurrentThread
    try {
      val placeholders = values.map(_ => "CAST(? AS NUMERIC)").mkString(", ")
      val stmt = Session.currentSession.connection.prepareStatement("SELECT " + placeholders)
      try {
        //CWE-89
        //SINK
        values.zipWithIndex.foreach { case (value, index) => stmt.setBigDecimal(index + 1, value) }
        val rs = stmt.executeQuery()
        try {
          val md = rs.getMetaData
          val n = md.getColumnCount
          if (rs.next()) {
            (1 to n).map(j => Option(rs.getObject(j)).fold("")(_.toString)).mkString(",")
          } else ""
        } finally {
          rs.close()
        }
      } finally {
        stmt.close()
      }
    } finally {
      session.unbindFromCurrentThread
      session.cleanup
    }
  }
}

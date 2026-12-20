import org.squeryl.{Session, SessionFactory}

object SqlService {
  def executeQuery(taintedSql: String): String = {
    // This endpoint supports a scalar integer query, not arbitrary SQL.
    val scalarQuery = "(?i)SELECT\\s+([+-]?[0-9]+)\\s*;?".r
    val value = (taintedSql.trim match {
      case scalarQuery(number) => number.toIntOption
      case _ => None
    }).getOrElse(throw new IllegalArgumentException("Only SELECT of a single integer is supported"))
    val session = SessionFactory.newSession
    session.bindToCurrentThread
    try {
      val stmt = Session.currentSession.connection.prepareStatement("SELECT CAST(? AS INTEGER)")
      try {
        //CWE-89
        //SINK
        stmt.setInt(1, value)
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
